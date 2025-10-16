#include <iostream>
#include <vector>
#include <string>

// Structure d'un noeud de l'arbre de Merkle
struct MerkleNode {
    std::string hash;      
    MerkleNode* left;      
    MerkleNode* right;     
    MerkleNode(const std::string& h) : hash(h), left(nullptr), right(nullptr) {}
};

std::string simpleHash(const std::string& data) {
    unsigned long long hash = 5381;
    for (char c : data) {
        hash = ((hash << 5) + hash) + static_cast<unsigned long long>(c); // h = h*33 + c
    }
    return std::to_string(hash);
}

// Construire l'arbre de Merkle à partir d'une liste de données
MerkleNode* buildMerkleTree(const std::vector<std::string>& dataList) {
    if (dataList.empty()) {
        return nullptr;
    }
    // 1. Créer les feuilles
    std::vector<MerkleNode*> nodes;
    for (const std::string& data : dataList) {
        std::string leafHash = simpleHash(data);
        MerkleNode* leafNode = new MerkleNode(leafHash);
        nodes.push_back(leafNode);
    }
    // 2. Combiner jusqu'à la racine
    while (nodes.size() > 1) {
        if (nodes.size() % 2 == 1) {
            // Si impair, dupliquer le dernier noeud
            MerkleNode* lastNode = nodes.back();
            MerkleNode* duplicateNode = new MerkleNode(lastNode->hash);
            nodes.push_back(duplicateNode);
        }
        // Créer les parents
        std::vector<MerkleNode*> parentLevel;
        for (size_t i = 0; i < nodes.size(); i += 2) {
            // Combiner les hash des deux enfants
            std::string combinedHash = nodes[i]->hash + nodes[i+1]->hash;
            std::string parentHash = simpleHash(combinedHash);
            MerkleNode* parentNode = new MerkleNode(parentHash);
            parentNode->left = nodes[i];
            parentNode->right = nodes[i+1];
            parentLevel.push_back(parentNode);
        }
        nodes = parentLevel; // passer au niveau supérieur
    }
    // Retourner la racine finale
    return nodes.front();
}

// Afficher le hash de la racine de l'arbre de Merkle
void printMerkleRoot(MerkleNode* root) {
    if (root == nullptr) {
        std::cout << "L'arbre de Merkle est vide." << std::endl;
    } else {
        std::cout << "Racine de l'arbre de Merkle: " << root->hash << std::endl;
    }
}

int main() {
    std::vector<std::string> data = {"Hello", "World", "Merkle", "Tree"};

    MerkleNode* root = buildMerkleTree(data);

    // Afficher le hash de la racine
    printMerkleRoot(root);

    return 0;
}
