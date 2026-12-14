#pragma once
#include <json-c/json.h>
#include <string>
#include <functional>

// The caller serializes decisions with the journal's interprocess lock.
class TransactionStore {
    const std::string anchor_;
public:
    explicit TransactionStore(const std::string& path):anchor_(path) {}
    void reconcilePreparation() const;
    void recoverIndex() const;
    void start(json_object* row) const;
    void transition(json_object* row) const;
    void rollback(json_object* row,const std::function<void()>& restoreAndVerify) const;
    json_object* current() const;
};
