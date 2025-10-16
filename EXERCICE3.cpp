#include <iostream>
#include <sstream>
#include <string>
#include <chrono>
#include <openssl/sha.h>
using namespace std;
#include <iomanip> 
// Fonction SHA-256 (via OpenSSL)
string sha256(const string &input) {
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256((unsigned char*)input.c_str(), input.size(), hash);
    stringstream ss;
    for(int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        ss << hex << setw(2) << setfill('0') << (int)hash[i];
    }
    return ss.str();
}

// Vérifie que le hash commence par 'difficulty' zéros hexadécimaux
bool validProof(const string &hash, int difficulty) {
    for(int i = 0; i < difficulty; i++) {
        if (hash[i] != '0') return false;
    }
    return true;
}

// Calcule par force brute un nonce valide pour le bloc
long minerPoW(const string &blockData, int difficulty) {
    long nonce = 0;
    while (true) {
        string hash = sha256(blockData + to_string(nonce));
        if (validProof(hash, difficulty)) {
            // Block found
            return nonce;
        }
        nonce++;
    }
}

int main() {
    string blockData = "Exemple de données de bloc";
    int difficulty = 4; // nombre de zéros requis en début de hash

    auto start = chrono::high_resolution_clock::now();
    long nonce = minerPoW(blockData, difficulty);
    auto end = chrono::high_resolution_clock::now();
    double elapsed = chrono::duration<double>(end - start).count();

    // Affiche le résultat et le temps écoulé
    cout << "PoW : Nonce trouvé = " << nonce << endl;
    cout << "PoW : Temps écoulé = " << elapsed << " s" << endl;

    string validHash = sha256(blockData + to_string(nonce));
    if (validProof(validHash, difficulty)) {
        cout << "Bloc PoW validé (hash=" << validHash << ")" << endl;
    }
    return 0;
}
