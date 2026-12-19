#ifndef HASH_MAP_H
#define HASH_MAP_H

#include <string>

// String -> int hash table written by hand for the DSA part of the project.
// Separate chaining (each bucket is a singly linked list), FNV-1a hashing,
// and doubling of the bucket array when the load factor goes above 0.75.
class HashMap {
public:
    explicit HashMap(int initialBuckets = 16)
        : buckets_(0), bucketCount_(0), size_(0) {
        int count = 1;
        while (count < initialBuckets) count *= 2;  // power of two
        allocate(count);
    }

    ~HashMap() { destroy(); }

    static unsigned int hash(const std::string& key) {
        unsigned int h = 2166136261u;                    // FNV offset basis
        for (size_t i = 0; i < key.size(); ++i) {
            h ^= static_cast<unsigned char>(key[i]);
            h *= 16777619u;                               // FNV prime
        }
        return h;
    }

    // Adds the key or replaces its value. Returns true if the key was new.
    bool insert(const std::string& key, int value) {
        Node* existing = findNode(key);
        if (existing) {
            existing->value = value;
            return false;
        }
        if ((size_ + 1) * 4 > bucketCount_ * 3) rehash(bucketCount_ * 2);
        unsigned int index = hash(key) & static_cast<unsigned int>(bucketCount_ - 1);
        Node* node = new Node;
        node->key = key;
        node->value = value;
        node->next = buckets_[index];
        buckets_[index] = node;
        ++size_;
        return true;
    }

    bool find(const std::string& key, int& value) const {
        Node* node = findNode(key);
        if (!node) return false;
        value = node->value;
        return true;
    }

    bool contains(const std::string& key) const { return findNode(key) != 0; }

    bool remove(const std::string& key) {
        unsigned int index = hash(key) & static_cast<unsigned int>(bucketCount_ - 1);
        Node* previous = 0;
        for (Node* node = buckets_[index]; node; node = node->next) {
            if (node->key == key) {
                if (previous) previous->next = node->next;
                else buckets_[index] = node->next;
                delete node;
                --size_;
                return true;
            }
            previous = node;
        }
        return false;
    }

    void clear() {
        int count = bucketCount_;
        destroy();
        allocate(count);
    }

    int size() const { return size_; }
    int bucketCount() const { return bucketCount_; }
    double loadFactor() const {
        return bucketCount_ ? static_cast<double>(size_) / bucketCount_ : 0.0;
    }

    // Length of the longest chain: shows how evenly the hash spreads keys.
    int longestChain() const {
        int longest = 0;
        for (int i = 0; i < bucketCount_; ++i) {
            int length = 0;
            for (Node* node = buckets_[i]; node; node = node->next) ++length;
            if (length > longest) longest = length;
        }
        return longest;
    }

private:
    struct Node {
        std::string key;
        int value;
        Node* next;
    };

    Node** buckets_;
    int bucketCount_;
    int size_;

    HashMap(const HashMap&);             // not copyable
    HashMap& operator=(const HashMap&);

    void allocate(int count) {
        buckets_ = new Node*[count];
        for (int i = 0; i < count; ++i) buckets_[i] = 0;
        bucketCount_ = count;
        size_ = 0;
    }

    void destroy() {
        for (int i = 0; i < bucketCount_; ++i) {
            Node* node = buckets_[i];
            while (node) {
                Node* next = node->next;
                delete node;
                node = next;
            }
        }
        delete[] buckets_;
        buckets_ = 0;
        bucketCount_ = 0;
        size_ = 0;
    }

    Node* findNode(const std::string& key) const {
        unsigned int index = hash(key) & static_cast<unsigned int>(bucketCount_ - 1);
        for (Node* node = buckets_[index]; node; node = node->next)
            if (node->key == key) return node;
        return 0;
    }

    // Moves every node into a bigger bucket array (no new allocations
    // for the nodes themselves).
    void rehash(int newCount) {
        Node** fresh = new Node*[newCount];
        for (int i = 0; i < newCount; ++i) fresh[i] = 0;
        for (int i = 0; i < bucketCount_; ++i) {
            Node* node = buckets_[i];
            while (node) {
                Node* next = node->next;
                unsigned int index = hash(node->key) &
                                     static_cast<unsigned int>(newCount - 1);
                node->next = fresh[index];
                fresh[index] = node;
                node = next;
            }
        }
        delete[] buckets_;
        buckets_ = fresh;
        bucketCount_ = newCount;
    }
};

#endif
