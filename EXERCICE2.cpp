#include <iostream>
#include <string>
#include <vector>
#include <ctime>
#include <sstream>
#include <iomanip>
#include <chrono>

using namespace std;

// Structure d'un bloc de la blockchain
struct Block {
    int index;
    time_t timestamp;
    string data;
    long long nonce;
    string hash;
    string previousHash;

    // Constructeur : on initialise index, données et hash précédent; timestamp = maintenant.
    Block(int idx, const string &data, const string &prevHash) {
        index = idx;
        this->data = data;
        previousHash = prevHash;
        timestamp = std::time(nullptr);
        nonce = 0;
        hash = ""; 
    }

    // Fonction de hachage simple (DJB2) sur une chaîne de texte.
    static unsigned long long simpleHash(const string &str) {
        unsigned long long hash = 5381;
        for (unsigned char c : str) {
            hash = ((hash << 5) + hash) + c; // hash * 33 + c
        }
        return hash;
    }

    // Calcule le hash du bloc courant en fonction de tous ses champs.
    string calculateHash() const {
        // Concaténer index, timestamp, data, nonce et previousHash pour former la source du hash.
        string toHash = to_string(index) + to_string(timestamp) + data + to_string(nonce) + previousHash;
        // Calculer la valeur numérique du hash.
        unsigned long long hashVal = simpleHash(toHash);
        // Convertir en hexadécimal (16 caractères, padding de '0')
        stringstream ss;
        ss << hex << setw(16) << setfill('0') << hashVal;
        return ss.str();
    }

    // Procédure de minage : incrémenter le nonce jusqu'à obtenir un hash valide avec 'difficulty' zéros initiaux.
    void mineBlock(int difficulty) {
        string target(difficulty, '0'); 
        while (true) {
            hash = calculateHash();
            if (hash.substr(0, difficulty) == target) {
                // Condition de PoW satisfaite
                break;
            }
            nonce++;
        }
    }
};

int main() {
    vector<Block> blockchain;
    // Créer le bloc genesis
    Block genesis(0, "Bloc Genesis", "0");
    genesis.hash = genesis.calculateHash();
    blockchain.push_back(genesis);

    // Miner des blocs de difficulté 1 à 5
    for (int diff = 1; diff <= 5; diff++) {
        int idx = blockchain.size();
        // Données du bloc (exemple simple)
        string data = "Bloc numéro " + to_string(idx);
        // Hash du bloc précédent
        string prevHash = blockchain.back().hash;
        Block newBlock(idx, data, prevHash);

        // Mesurer le temps de minage
        auto t1 = chrono::high_resolution_clock::now();
        newBlock.mineBlock(diff);
        auto t2 = chrono::high_resolution_clock::now();
        long long time_ms = chrono::duration_cast<chrono::milliseconds>(t2 - t1).count();

        // Afficher le résultat
        cout << "Bloc " << newBlock.index 
             << " (difficulté " << diff << ") miné en " 
             << time_ms << " ms, nonce=" << newBlock.nonce 
             << ", hash=" << newBlock.hash << endl;

        blockchain.push_back(newBlock);
    }
    return 0;
}
