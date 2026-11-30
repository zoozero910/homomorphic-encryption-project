// Unified BFV benchmark: per-user ciphertexts vs SIMD batches of up to 4096 users.
// Based on the supplied benchmark_large.cpp. Requires Microsoft SEAL 4.7.2.
#include <seal/seal.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;
using namespace seal;
using Clock = chrono::steady_clock;
constexpr int REGION_COUNT = 10;
constexpr int AGE_COUNT = 6;
constexpr int SEARCH_REGION = 0;
constexpr int SEARCH_AGE = 20;
constexpr int SEARCH_AGE_INDEX = SEARCH_AGE / 10 - 1;

struct User { int id, region, age_group, purchase_amount; };
struct EncryptedResult { Ciphertext count, amount; };
struct Counts {
    uint64_t encrypt = 0, encode = 0, multiply = 0, relinearize = 0;
    uint64_t rotate = 0, add = 0;
};
struct Times {
    double preparation = 0, encode = 0, encrypt = 0, multiply = 0;
    double relinearize = 0, rotate = 0, add = 0;
    double calculation = 0, full_encryption = 0, decrypt = 0;
};
struct Stats {
    Counts n;
    Times t;
    EncryptedResult value;
    uint64_t ciphertexts_generated = 0;
    int noise_budget = 0;
    array<uint64_t,2> plain_value{0, 0};
};

static double elapsed_ms(Clock::time_point begin) {
    return chrono::duration<double, milli>(Clock::now() - begin).count();
}
template<typename Function>
void timed(double &total_ms, uint64_t &calls, Function function) {
    auto start = Clock::now();
    function();
    total_ms += elapsed_ms(start);
    ++calls;
}
static vector<User> load_users(const string &filename) {
    ifstream file(filename);
    if (!file) throw runtime_error("CSV file cannot be opened: " + filename);
    string line;
    getline(file, line); // CSV header
    vector<User> users;
    while (getline(file, line)) {
        if (line.empty()) continue;
        stringstream ss(line), part;
        array<string,4> cols;
        for (auto &col : cols) {
            if (!getline(ss, col, ',')) throw runtime_error("Invalid CSV row: " + line);
        }
        User u{stoi(cols[0]), stoi(cols[1]), stoi(cols[2]), stoi(cols[3])};
        if (u.region < 0 || u.region >= REGION_COUNT ||
            u.age_group < 10 || u.age_group > 60 || u.age_group % 10 != 0 ||
            u.purchase_amount < 0 || u.purchase_amount % 1000 != 0) {
            throw runtime_error("Invalid user data in CSV");
        }
        users.push_back(u);
    }
    if (users.empty()) throw runtime_error("CSV has no users");
    return users;
}

int main(int argc, char **argv) {
    try {
        if (argc < 2 || argc > 3) {
            cerr << "Usage: " << argv[0] << " <users.csv> [results.csv]\n";
            return 2;
        }
        vector<User> users = load_users(argv[1]);
        EncryptionParameters parms(scheme_type::bfv);
        const size_t degree = 8192;
        parms.set_poly_modulus_degree(degree);
        parms.set_coeff_modulus(CoeffModulus::BFVDefault(degree));
        parms.set_plain_modulus(PlainModulus::Batching(degree, 20));
        SEALContext context(parms);
        if (!context.parameters_set()) throw runtime_error("Invalid BFV parameters");
        KeyGenerator keygen(context);
        SecretKey secret_key = keygen.secret_key();
        PublicKey public_key; keygen.create_public_key(public_key);
        RelinKeys relin_keys; keygen.create_relin_keys(relin_keys);
        GaloisKeys galois_keys; keygen.create_galois_keys(galois_keys);
        Encryptor encryptor(context, public_key);
        Evaluator evaluator(context);
        Decryptor decryptor(context, secret_key);
        BatchEncoder encoder(context);
        const size_t slots = encoder.slot_count();
        const size_t capacity = slots / 2;
        const size_t batches = (users.size() + capacity - 1) / capacity;

        uint64_t maximum_sum = 0, expected_count = 0, expected_amount = 0;
        for (const auto &u : users) {
            maximum_sum += static_cast<uint64_t>(u.purchase_amount / 1000);
            if (u.region == SEARCH_REGION && u.age_group == SEARCH_AGE) {
                ++expected_count;
                expected_amount += static_cast<uint64_t>(u.purchase_amount);
            }
        }
        if (maximum_sum >= parms.plain_modulus().value() ||
            users.size() >= parms.plain_modulus().value()) {
            throw runtime_error("Potential BFV plaintext modulus wraparound");
        }

        auto encrypt_vector = [&](const vector<uint64_t> &values, Stats &stats) {
            Plaintext plain;
            Ciphertext encrypted;
            timed(stats.t.encode, stats.n.encode, [&]{ encoder.encode(values, plain); });
            timed(stats.t.encrypt, stats.n.encrypt, [&]{ encryptor.encrypt(plain, encrypted); });
            ++stats.ciphertexts_generated;
            return encrypted;
        };
        auto multiply = [&](const Ciphertext &a, const Ciphertext &b, Ciphertext &out, Stats &s) {
            timed(s.t.multiply, s.n.multiply, [&]{ evaluator.multiply(a,b,out); });
        };
        auto relinearize = [&](Ciphertext &ct, Stats &s) {
            timed(s.t.relinearize, s.n.relinearize,
                  [&]{ evaluator.relinearize_inplace(ct,relin_keys); });
        };
        auto add = [&](Ciphertext &ct, const Ciphertext &other, Stats &s) {
            timed(s.t.add, s.n.add, [&]{ evaluator.add_inplace(ct,other); });
        };
        auto rotate = [&](const Ciphertext &ct, int step, Ciphertext &out, Stats &s) {
            timed(s.t.rotate, s.n.rotate,
                  [&]{ evaluator.rotate_rows(ct,step,galois_keys,out); });
        };
        auto decrypt_result = [&](Stats &stats) {
            auto start = Clock::now();
            Plaintext count_plain, amount_plain;
            decryptor.decrypt(stats.value.count, count_plain);
            decryptor.decrypt(stats.value.amount, amount_plain);
            vector<uint64_t> counts, amounts;
            encoder.decode(count_plain, counts);
            encoder.decode(amount_plain, amounts);
            stats.plain_value = {counts[0], amounts[0]*1000};
            stats.t.decrypt = elapsed_ms(start);
            stats.noise_budget = decryptor.invariant_noise_budget(stats.value.amount);
        };

        Stats individual;
        bool first_user = true;
        for (const User &user : users) {
            auto enc_start = Clock::now();
            array<Ciphertext, REGION_COUNT> regions;
            array<Ciphertext, AGE_COUNT> ages;
            Ciphertext amount;
            auto prep_start = Clock::now();
            int age_index = user.age_group / 10 - 1;
            individual.t.preparation += elapsed_ms(prep_start);
            for (int j=0; j<REGION_COUNT; ++j) {
                prep_start = Clock::now();
                vector<uint64_t> v(slots,0); v[0] = (user.region==j) ? 1 : 0;
                individual.t.preparation += elapsed_ms(prep_start);
                regions[j] = encrypt_vector(v, individual);
            }
            for (int j=0; j<AGE_COUNT; ++j) {
                prep_start = Clock::now();
                vector<uint64_t> v(slots,0); v[0] = (age_index==j) ? 1 : 0;
                individual.t.preparation += elapsed_ms(prep_start);
                ages[j] = encrypt_vector(v, individual);
            }
            prep_start = Clock::now();
            vector<uint64_t> v(slots,0); v[0] = user.purchase_amount/1000;
            individual.t.preparation += elapsed_ms(prep_start);
            amount = encrypt_vector(v, individual);
            individual.t.full_encryption += elapsed_ms(enc_start);

            auto calc_start = Clock::now();
            Ciphertext match, filtered;
            multiply(regions[SEARCH_REGION],ages[SEARCH_AGE_INDEX],match,individual);
            relinearize(match,individual);
            multiply(match,amount,filtered,individual);
            relinearize(filtered,individual);
            if (first_user) {
                individual.value.count = std::move(match);
                individual.value.amount = std::move(filtered);
                first_user = false;
            } else {
                add(individual.value.count, match, individual);
                add(individual.value.amount, filtered, individual);
            }
            individual.t.calculation += elapsed_ms(calc_start);
        }
        decrypt_result(individual);

        Stats simd;
        bool first_batch = true;
        for (size_t begin=0; begin<users.size(); begin+=capacity) {
            size_t batch_size = min(capacity, users.size()-begin);
            auto enc_start = Clock::now();
            auto prep_start = Clock::now();
            vector<vector<uint64_t>> region_slots(REGION_COUNT,vector<uint64_t>(slots,0));
            vector<vector<uint64_t>> age_slots(AGE_COUNT,vector<uint64_t>(slots,0));
            vector<uint64_t> amount_slots(slots,0);
            for (size_t i=0; i<batch_size; ++i) {
                const User &u = users[begin+i];
                region_slots[u.region][i] = 1;
                age_slots[u.age_group/10-1][i] = 1;
                amount_slots[i] = u.purchase_amount/1000;
            }
            simd.t.preparation += elapsed_ms(prep_start);
            vector<Ciphertext> regions(REGION_COUNT), ages(AGE_COUNT);
            for (int j=0; j<REGION_COUNT; ++j) regions[j] = encrypt_vector(region_slots[j],simd);
            for (int j=0; j<AGE_COUNT; ++j) ages[j] = encrypt_vector(age_slots[j],simd);
            Ciphertext amount = encrypt_vector(amount_slots,simd);
            simd.t.full_encryption += elapsed_ms(enc_start);

            auto calc_start = Clock::now();
            Ciphertext match, filtered;
            multiply(regions[SEARCH_REGION],ages[SEARCH_AGE_INDEX],match,simd);
            relinearize(match,simd);
            multiply(match,amount,filtered,simd);
            relinearize(filtered,simd);
            auto sum_slots = [&](Ciphertext input) {
                for (size_t step=1; step<batch_size; step*=2) {
                    Ciphertext shifted;
                    rotate(input, static_cast<int>(step),shifted,simd);
                    add(input,shifted,simd);
                }
                return input;
            };
            Ciphertext batch_count = sum_slots(std::move(match));
            Ciphertext batch_amount = sum_slots(std::move(filtered));
            if (first_batch) {
                simd.value.count = std::move(batch_count);
                simd.value.amount = std::move(batch_amount);
                first_batch = false;
            } else {
                add(simd.value.count,batch_count,simd);
                add(simd.value.amount,batch_amount,simd);
            }
            simd.t.calculation += elapsed_ms(calc_start);
        }
        decrypt_result(simd);

        bool correct = individual.plain_value[0]==expected_count &&
                       individual.plain_value[1]==expected_amount &&
                       simd.plain_value[0]==expected_count &&
                       simd.plain_value[1]==expected_amount;
        cout << fixed << setprecision(3);
        cout << "Users=" << users.size() << " capacity=" << capacity
             << " batches=" << batches << " expected_count=" << expected_count
             << " expected_amount=" << expected_amount << "\n";
        cout << "Verification: " << (correct ? "PASS" : "FAIL") << "\n";
        auto show = [&](const string &name,const Stats &s) {
            cout << "\n[" << name << "] ciphertexts=" << s.ciphertexts_generated
                 << " count=" << s.plain_value[0] << " amount=" << s.plain_value[1]
                 << " noise=" << s.noise_budget << " bits\n";
            cout << "Encryption-stage total=" << s.t.full_encryption
                 << " ms (preparation=" << s.t.preparation
                 << ", encode=" << s.t.encode << ", encrypt=" << s.t.encrypt << ")\n";
            cout << "Calculation-stage total=" << s.t.calculation
                 << " ms; decrypt+decode=" << s.t.decrypt << " ms\n";
            cout << "Operation          count       cumulative_ms\n";
            cout << "encode             " << s.n.encode << "      " << s.t.encode << "\n";
            cout << "encrypt            " << s.n.encrypt << "      " << s.t.encrypt << "\n";
            cout << "multiply           " << s.n.multiply << "      " << s.t.multiply << "\n";
            cout << "relinearize        " << s.n.relinearize << "      " << s.t.relinearize << "\n";
            cout << "rotate             " << s.n.rotate << "      " << s.t.rotate << "\n";
            cout << "add                " << s.n.add << "      " << s.t.add << "\n";
        };
        show("individual",individual); show("simd",simd);
        if (argc == 3) {
            const string output = argv[2];
            ifstream check(output);
            bool header = !check.good() || check.peek()==ifstream::traits_type::eof();
            check.close();
            ofstream csv(output,ios::app);
            if (!csv) throw runtime_error("Cannot write results CSV: " + output);
            if (header) csv << "users,batches,mode,correct,count,amount,ciphertexts,noise_bits,full_encryption_ms,preparation_ms,encode_ms,encrypt_ms,calculation_ms,multiply_ms,relinearize_ms,rotate_ms,add_ms,decrypt_ms,encode_count,encrypt_count,multiply_count,relinearize_count,rotate_count,add_count\n";
            auto record = [&](const string &mode,const Stats &s) {
                csv << fixed << setprecision(6)
                    << users.size() << ',' << batches << ',' << mode << ',' << (correct?1:0)
                    << ',' << s.plain_value[0] << ',' << s.plain_value[1]
                    << ',' << s.ciphertexts_generated << ',' << s.noise_budget
                    << ',' << s.t.full_encryption << ',' << s.t.preparation
                    << ',' << s.t.encode << ',' << s.t.encrypt << ',' << s.t.calculation
                    << ',' << s.t.multiply << ',' << s.t.relinearize << ',' << s.t.rotate
                    << ',' << s.t.add << ',' << s.t.decrypt
                    << ',' << s.n.encode << ',' << s.n.encrypt << ',' << s.n.multiply
                    << ',' << s.n.relinearize << ',' << s.n.rotate << ',' << s.n.add << '\n';
            };
            record("individual",individual);
            record("simd",simd);
            cout << "\nCSV appended: " << output << "\n";
        }
        return correct ? 0 : 1;
    } catch (const exception &e) {
        cerr << "ERROR: " << e.what() << "\n";
        return 1;
    }
}
