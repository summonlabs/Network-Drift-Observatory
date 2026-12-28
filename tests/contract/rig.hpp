// An observatory with a clock the case sets, for proving single promises.
#ifndef NDO_TESTS_CONTRACT_RIG_HPP
#define NDO_TESTS_CONTRACT_RIG_HPP

#include <functional>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include "test_framework.hpp"
#include "test_support.hpp"

namespace contract {

using namespace ndotest;

inline ndo::Value Text(const std::string& text) { return ndo::Value::MakeString(text); }
inline ndo::Value Number(std::int64_t value) { return ndo::Value::MakeInt(value); }

class Rig {
 public:
  using Change = std::function<void(ndo::ObservatoryConfig&)>;
  explicit Rig(const Change& change = {}) : observatory_(Config(change), [this] { return clock; }) {
    NDO_CHECK_STATUS(observatory_.Start());
  }
  ~Rig() { observatory_.Stop(); }
  Rig(const Rig&) = delete;
  Rig& operator=(const Rig&) = delete;

  ndo::Observatory& operator*() { return observatory_; }
  ndo::Observatory* operator->() { return &observatory_; }

  ndo::Status Commit(const ndo::IntentGenerationDocument& document) {
    ndo::IntentCommitReport report;
    return observatory_.PublishIntent(document, report);
  }
  ndo::Status Observe(ndo::ObservationSnapshot snapshot) {
    SealSnapshot(snapshot);
    return observatory_.IngestObservation(std::move(snapshot), admission);
  }
  // Evaluates, and returns what was found out about one target.
  ndo::TargetEvaluation Evaluate(const std::string& target = "switch/1") {
    const auto outcome = observatory_.EvaluateAt(clock, true);
    NDO_CHECK_STATUS(outcome.ok() ? ndo::Status::Ok() : outcome.status());
    if (outcome.ok()) {
      for (const auto& evaluation : outcome.value().targets) {
        if (evaluation.target == Target(target)) return evaluation;
      }
    }
    return {};
  }
  std::vector<ndo::Finding> Findings() {
    ndo::QuerySpec spec;
    spec.limit = 1000000;
    spec.include_resolved = spec.include_superseded = spec.include_retired = true;
    return observatory_.Query(spec).value().findings;
  }
  std::vector<ndo::Finding> Live() {
    std::vector<ndo::Finding> live;
    for (const auto& finding : Findings()) {
      if (ndo::IsLiveState(finding.state)) live.push_back(finding);
    }
    return live;
  }
  // The one finding of a case that expects exactly one.
  ndo::Finding Only() {
    const auto findings = Findings();
    NDO_CHECK_EQ(findings.size(), std::size_t{1});
    return findings.empty() ? ndo::Finding{} : findings.front();
  }

  ndo::NdoTime clock{FixedTime(1000)};
  ndo::ObservationAdmission admission;

 private:
  static ndo::ObservatoryConfig Config(const Change& change) {
    ndo::ObservatoryConfig config;
    config.policy = SyntheticPolicy();
    config.epoch = ndo::FabricEpoch::FromValue(1);
    config.incarnation = ndo::Incarnation::FromValue(1);
    if (change) change(config);
    return config;
  }
  ndo::Observatory observatory_;
};

// Intent and observation of one object with an mtu.
inline ndo::IntentGenerationDocument Intent(std::uint64_t generation = 1,
                                            const std::string& target = "switch/1") {
  auto document = MakeIntent(target, generation);
  AddIntentObject(document, "port/1", "mtu", Number(1500));
  return document;
}
inline ndo::ObservationSnapshot Seen(std::uint64_t sequence, std::int64_t mtu,
                                     const std::string& target = "switch/1",
                                     const std::string& source = "collector/a") {
  auto snapshot = MakeSnapshot(source, target, sequence, FixedTime(1000));
  AddObservedObject(snapshot, "port/1", "mtu", Number(mtu));
  return snapshot;
}

}  // namespace contract

#endif  // NDO_TESTS_CONTRACT_RIG_HPP
