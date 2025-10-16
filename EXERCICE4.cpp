

#include <bits/stdc++.h>
using namespace std;


typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;

static inline u32 rotr(u32 x, u32 n) { return (x >> n) | (x << (32 - n)); }
static inline u32 ch(u32 x, u32 y, u32 z) { return (x & y) ^ (~x & z); }
static inline u32 maj(u32 x, u32 y, u32 z) { return (x & y) ^ (x & z) ^ (y & z); }
static inline u32 bsig0(u32 x) { return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22); }
static inline u32 bsig1(u32 x) { return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25); }
static inline u32 ssig0(u32 x) { return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3); }
static inline u32 ssig1(u32 x) { return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10); }

string toHex(const unsigned char* digest, size_t len) {
    static const char* hex = "0123456789abcdef";
    string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(hex[(digest[i] >> 4) & 0xF]);
        out.push_back(hex[digest[i] & 0xF]);
    }
    return out;
}

string sha256(const string &message) {
    // initial hash values
    const u32 H0[8] = {
        0x6a09e667, 0xbb67ae85,
        0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c,
        0x1f83d9ab, 0x5be0cd19
    };
    const u32 K[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    };

    // Pre-processing
    vector<u8> bytes(message.begin(), message.end());
    u64 ml = (u64)bytes.size() * 8ULL;
    // append '1' bit (1000 0000)
    bytes.push_back(0x80);
    // append k zero bytes until message length ≡ 56 (mod 64)
    while ((bytes.size() % 64) != 56) bytes.push_back(0x00);
    // append message length in bits as 64-bit big-endian integer
    for (int i = 7; i >= 0; --i) bytes.push_back((u8)((ml >> (i * 8)) & 0xFF));

    // Process the message in successive 512-bit chunks
    u32 H[8];
    for (int i = 0; i < 8; ++i) H[i] = H0[i];

    for (size_t chunk = 0; chunk < bytes.size(); chunk += 64) {
        u32 W[64];
        // Copy chunk into first 16 words W[0..15] as big-endian
        for (int t = 0; t < 16; ++t) {
            size_t idx = chunk + t * 4;
            W[t] = ((u32)bytes[idx] << 24) | ((u32)bytes[idx+1] << 16) | ((u32)bytes[idx+2] << 8) | ((u32)bytes[idx+3]);
        }
        // Extend the first 16 words into the remaining 48 words W[16..63]
        for (int t = 16; t < 64; ++t) {
            W[t] = ssig1(W[t-2]) + W[t-7] + ssig0(W[t-15]) + W[t-16];
        }
        // Initialize working variables
        u32 a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
        // Main loop
        for (int t = 0; t < 64; ++t) {
            u32 T1 = h + bsig1(e) + ch(e, f, g) + K[t] + W[t];
            u32 T2 = bsig0(a) + maj(a, b, c);
            h = g; g = f; f = e; e = d + T1;
            d = c; c = b; b = a; a = T1 + T2;
        }
        // Add the compressed chunk to the current hash value
        H[0] += a; H[1] += b; H[2] += c; H[3] += d;
        H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    }

    // Produce the final hash value (big-endian)
    unsigned char digest[32];
    for (int i = 0; i < 8; ++i) {
        digest[i*4 + 0] = (unsigned char)((H[i] >> 24) & 0xFF);
        digest[i*4 + 1] = (unsigned char)((H[i] >> 16) & 0xFF);
        digest[i*4 + 2] = (unsigned char)((H[i] >> 8) & 0xFF);
        digest[i*4 + 3] = (unsigned char)(H[i] & 0xFF);
    }
    return toHex(digest, 32);
}

// -------------------- Data structures --------------------

struct Transaction {
    string id;
    string sender;
    string receiver;
    double amount;
    Transaction() {}
    Transaction(string _id, string _s, string _r, double _a)
        : id(move(_id)), sender(move(_s)), receiver(move(_r)), amount(_a) {}

    string toString() const {
        ostringstream ss;
        ss << id << "|" << sender << "->" << receiver << ":" << amount;
        return ss.str();
    }
};

// Merkle root: take vector of transactions, hash each tx, then iteratively combine pairs
string merkleRoot(const vector<Transaction>& txs) {
    if (txs.empty()) return sha256(""); // empty tree -> hash of empty
    vector<string> layer;
    layer.reserve(txs.size());
    for (const auto &t : txs) layer.push_back(sha256(t.toString()));
    while (layer.size() > 1) {
        vector<string> next;
        for (size_t i = 0; i < layer.size(); i += 2) {
            if (i + 1 < layer.size()) {
                next.push_back(sha256(layer[i] + layer[i+1]));
            } else {
                // duplicate last if odd number
                next.push_back(sha256(layer[i] + layer[i]));
            }
        }
        layer.swap(next);
    }
    return layer[0];
}

struct Block {
    int index;
    string timestamp;
    string previousHash;
    vector<Transaction> transactions;
    string merkleRootHash;
    long long nonce;
    string hash;
    bool isPoSValidated;
    string posValidator;

    Block() : index(0), nonce(0), isPoSValidated(false) {}

    Block(int idx, const string &prevHash, const vector<Transaction> &txs)
        : index(idx), previousHash(prevHash), transactions(txs), nonce(0), isPoSValidated(false) {
        // timestamp
        auto t = chrono::system_clock::now();
        auto tt = chrono::system_clock::to_time_t(t);
        ostringstream ss;
        ss << put_time(localtime(&tt), "%Y-%m-%d %H:%M:%S");
        timestamp = ss.str();
        merkleRootHash = merkleRoot(transactions);
        hash = calculateHash(); // initial hash (nonce = 0)
    }

    string calculateHash() const {
        ostringstream ss;
        ss << index << timestamp << previousHash << merkleRootHash << nonce << (isPoSValidated ? posValidator : "");
        return sha256(ss.str());
    }

    // PoW mining: find a nonce so that hash has 'difficulty' leading zeros (hex digits)
    void mineBlock(int difficulty) {
        string target(difficulty, '0');
        nonce = 0;
        while (true) {
            hash = calculateHash();
            if (hash.substr(0, difficulty) == target) break;
            ++nonce;
        }
    }
};

// -------------------- Blockchain --------------------

class Blockchain {
public:
    vector<Block> chain;

    Blockchain() {
        vector<Transaction> genesisTxs = { Transaction("0", "genesis", "network", 0.0) };
        Block genesis(0, "0", genesisTxs);
        genesis.hash = genesis.calculateHash();
        chain.push_back(genesis);
    }

    Block getLatestBlock() const { return chain.back(); }

    double addBlockPoW(vector<Transaction> txs, int difficulty) {
        Block newBlock(chain.size(), getLatestBlock().hash, txs);
        auto t0 = chrono::high_resolution_clock::now();
        newBlock.mineBlock(difficulty);
        auto t1 = chrono::high_resolution_clock::now();
        double elapsed = chrono::duration<double>(t1 - t0).count();
        chain.push_back(newBlock);
        return elapsed;
    }

    double addBlockPoS(vector<Transaction> txs, const string &validator) {
        Block newBlock(chain.size(), getLatestBlock().hash, txs);
        auto t0 = chrono::high_resolution_clock::now();
        // Mark as validated by validator — no mining
        newBlock.isPoSValidated = true;
        newBlock.posValidator = validator;
        newBlock.hash = newBlock.calculateHash();
        auto t1 = chrono::high_resolution_clock::now();
        double elapsed = chrono::duration<double>(t1 - t0).count();
        chain.push_back(newBlock);
        return elapsed;
    }

    bool isChainValid() const {
        for (size_t i = 1; i < chain.size(); ++i) {
            const Block &curr = chain[i];
            const Block &prev = chain[i-1];
            if (curr.hash != curr.calculateHash()) {
                cerr << "Invalid hash at block " << curr.index << endl;
                return false;
            }
            if (curr.previousHash != prev.hash) {
                cerr << "Invalid previousHash at block " << curr.index << endl;
                return false;
            }
        }
        return true;
    }

    void printSummary() const {
        cout << "Blockchain summary (" << chain.size() << " blocks):\n";
        for (const auto &b : chain) {
            cout << "Block " << b.index << " | prev=" << b.previousHash.substr(0,10)
                 << " | hash=" << b.hash.substr(0,16)
                 << " | merkle=" << b.merkleRootHash.substr(0,10)
                 << " | nonce=" << b.nonce;
            if (b.isPoSValidated) cout << " | PoS by " << b.posValidator;
            cout << "\n";
        }
    }
};

// -------------------- PoS selection --------------------

string chooseValidatorWeighted(const vector<pair<string,double>> &validators) {
    double total = 0.0;
    for (auto &p : validators) total += p.second;
    static random_device rd;
    static mt19937 gen(rd());
    uniform_real_distribution<> dis(0.0, total);
    double r = dis(gen);
    double cum = 0.0;
    for (const auto &p : validators) {
        cum += p.second;
        if (r <= cum) return p.first;
    }
    return validators.empty() ? string("none") : validators.back().first;
}

// -------------------- Helper: generate fake transactions --------------------
vector<Transaction> makeTransactions(int count, int startId = 0) {
    vector<Transaction> txs;
    txs.reserve(count);
    for (int i = 0; i < count; ++i) {
        ostringstream id; id << (startId + i);
        ostringstream s; s << "Alice" << ((startId + i) % 5);
        ostringstream r; r << "Bob" << ((startId + i) % 7);
        double amount = ((startId + i) % 100) + 1.0;
        txs.emplace_back(id.str(), s.str(), r.str(), amount);
    }
    return txs;
}

// -------------------- Main: runs experiments and compares PoW vs PoS --------------------

int main() {
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    cout << "Mini Blockchain (PoW vs PoS) - demo\n";
    cout << "Note: difficulty is number of leading hex zeros required in hash.\n\n";

    // PARAMETERS (you can adjust)
    int blocksToAdd = 5;          // number of blocks to add for each test
    int txPerBlock = 10;          // number of transactions per block
    int powDifficulty = 3;        // difficulty for PoW (3 hex zeros = moderate). Increase for slower runs.
    cout << "Configuration: blocks=" << blocksToAdd << " tx/block=" << txPerBlock << " powDifficulty=" << powDifficulty << "\n\n";

    // ----------------- Test PoW -----------------
    cout << "== PoW test ==\n";
    Blockchain chainPow;
    vector<double> powTimes;
    powTimes.reserve(blocksToAdd);
    for (int i = 0; i < blocksToAdd; ++i) {
        auto txs = makeTransactions(txPerBlock, i * txPerBlock + 1);
        cout << "Mining block " << i+1 << " ... ";
        double t = chainPow.addBlockPoW(txs, powDifficulty);
        powTimes.push_back(t);
        cout << "done (" << fixed << setprecision(4) << t << " s)\n";
    }
    cout << "PoW chain valid? " << (chainPow.isChainValid() ? "YES" : "NO") << "\n\n";

    // ----------------- Test PoS -----------------
    cout << "== PoS test ==\n";
    Blockchain chainPos;
    // define validators with stakes
    vector<pair<string,double>> validators = {
        {"ValA", 10.0},
        {"ValB", 30.0},
        {"ValC", 60.0}
    };
    vector<double> posTimes;
    posTimes.reserve(blocksToAdd);
    for (int i = 0; i < blocksToAdd; ++i) {
        auto txs = makeTransactions(txPerBlock, i * txPerBlock + 1001);
        string validator = chooseValidatorWeighted(validators);
        cout << "Validating block " << i+1 << " by " << validator << " ... ";
        double t = chainPos.addBlockPoS(txs, validator);
        posTimes.push_back(t);
        cout << "done (" << scientific << setprecision(6) << t << " s)\n";
    }
    cout << "PoS chain valid? " << (chainPos.isChainValid() ? "YES" : "NO") << "\n\n";

    // ----------------- Analysis -----------------
    auto mean = [](const vector<double>& v) {
        if (v.empty()) return 0.0;
        double s = 0.0;
        for (double x : v) s += x;
        return s / v.size();
    };
    double meanPow = mean(powTimes);
    double meanPos = mean(posTimes);

    cout << "=== Comparative results ===\n";
    cout << "PoW: " << blocksToAdd << " blocks, mean time per block = " << fixed << setprecision(6) << meanPow << " s\n";
    cout << "PoS: " << blocksToAdd << " blocks, mean time per block = " << fixed << setprecision(6) << meanPos << " s\n";
    cout << "\nObservations:\n";
    cout << "- PoS validation is essentially instantaneous (no mining loop), so time ~ microseconds.\n";
    cout << "- PoW mining time depends strongly on difficulty; here difficulty=" << powDifficulty << " -> mean ~ " << meanPow << " s.\n";
    cout << "- Resource approximation: PoW consumes CPU proportional to the number of hash attempts; PoS minimal CPU.\n\n";

    cout << "PoW chain (last blocks):\n";
    chainPow.printSummary();
    cout << "\nPoS chain (last blocks):\n";
    chainPos.printSummary();

    cout << "\nEnd of demo.\n";
    return 0;
}
