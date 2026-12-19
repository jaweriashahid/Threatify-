#ifndef STACK_H
#define STACK_H

#include "IncidentReport.h"

template <int Capacity>
class Stack {
public:
    Stack() : top_(0) {}

    bool push(const IncidentReport& value) {
        if (top_ == Capacity) return false;
        data_[top_++] = value;
        return true;
    }

    bool pop(IncidentReport& value) {
        if (top_ == 0) return false;
        value = data_[--top_];
        return true;
    }

    bool peek(IncidentReport& value) const {
        if (top_ == 0) return false;
        value = data_[top_ - 1];
        return true;
    }

    bool empty() const { return top_ == 0; }
    int size() const { return top_; }

private:
    IncidentReport data_[Capacity];
    int top_;
};

#endif
