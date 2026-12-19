#ifndef QUEUE_H
#define QUEUE_H

template <int Capacity>
class Queue {
public:
    Queue() : front_(0), rear_(0), count_(0) {}

    bool push(int value) {
        if (count_ == Capacity) return false;
        data_[rear_] = value;
        rear_ = (rear_ + 1) % Capacity;
        ++count_;
        return true;
    }

    bool pop(int& value) {
        if (count_ == 0) return false;
        value = data_[front_];
        front_ = (front_ + 1) % Capacity;
        --count_;
        return true;
    }

    bool peek(int& value) const {
        if (count_ == 0) return false;
        value = data_[front_];
        return true;
    }

    bool empty() const { return count_ == 0; }
    bool full() const { return count_ == Capacity; }
    int size() const { return count_; }

private:
    int data_[Capacity];
    int front_;
    int rear_;
    int count_;
};

#endif
