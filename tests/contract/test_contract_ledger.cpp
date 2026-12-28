// Promises about the ledger of findings and evidence.
#include "contract/rig.hpp"

using namespace contract;

namespace {
ndo::ObservatoryPolicy Requiring(const std::string& target) {
  auto policy = SyntheticPolicy();
  policy.required_targets.push_back(Target(target));
  return policy;
}
}  // namespace

NDO_TEST(FirstCommitEndsTheMissingIntentFinding) {
  Rig rig([](ndo::ObservatoryConfig& config) { config.policy = Requiring("switch/1"); });
  rig.Evaluate();
  NDO_CHECK_EQ(rig.Live().size(), std::size_t{1});
  NDO_CHECK_STATUS(rig.Commit(Intent()));
  NDO_CHECK_EQ(rig.Live().size(), std::size_t{0});
}

NDO_TEST(TargetPolicyNoLongerRequiresLosesItsFinding) {
  Rig rig([](ndo::ObservatoryConfig& config) { config.policy = Requiring("switch/1"); });
  rig.Evaluate();
  NDO_CHECK_STATUS(rig->SetPolicy(SyntheticPolicy(), rig.clock));
  rig.Evaluate();
  NDO_CHECK_EQ(rig.Live().size(), std::size_t{0});
}

NDO_TEST(ObservedTargetsAreBounded) {
  Rig rig([](ndo::ObservatoryConfig& config) { config.limits.max_targets = 2; });
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 1500, "switch/1")));
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 1500, "switch/2")));
  NDO_CHECK_REFUSED(rig.Observe(Seen(1, 1500, "switch/3")), ndo::ReasonCode::LimitObjectsExceeded);
  NDO_CHECK_EQ(rig->Stats().targets, std::size_t{2});
}

NDO_TEST(ObservationSourcesAreBounded) {
  Rig rig([](ndo::ObservatoryConfig& config) { config.limits.max_sources = 2; });
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 1500, "switch/1", "collector/a")));
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 1500, "switch/1", "collector/b")));
  NDO_CHECK_REFUSED(rig.Observe(Seen(1, 1500, "switch/1", "collector/c")),
                    ndo::ReasonCode::LimitObjectsExceeded);
}

NDO_TEST(EarlierSequenceWithOtherContentIsAConflict) {
  Rig rig;
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 1500)));
  NDO_CHECK_STATUS(rig.Observe(Seen(2, 1500)));
  NDO_CHECK_REFUSED(rig.Observe(Seen(1, 9000)), ndo::ReasonCode::ObservationDuplicateConflicting);
}

NDO_TEST(SequenceOfANewIncarnationIsNotOld) {
  Rig rig;
  NDO_CHECK_STATUS(rig.Observe(Seen(5, 1500)));
  auto restarted = Seen(1, 1500);
  restarted.incarnation = ndo::Incarnation::FromValue(2);
  NDO_CHECK_STATUS(rig.Observe(restarted));
  NDO_CHECK(!rig.admission.superseded_older);
}

NDO_TEST(ObservationDeliveredAgainAfterARestartIsLive) {
  Rig rig;
  NDO_CHECK_STATUS(rig.Commit(Intent()));
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 1500)));
  NDO_CHECK_STATUS(rig->RotateIncarnation(ndo::Incarnation::FromValue(2),
                                          ndo::FabricEpoch::FromValue(1), rig.clock));
  NDO_CHECK(!rig.Evaluate().compliance_decidable);
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 1500)));
  NDO_CHECK(rig.Evaluate().compliant);
}

NDO_TEST(OneObservationConfirmsOnce) {
  Rig rig([](ndo::ObservatoryConfig& config) { config.policy.resolution_confirmations = 2; });
  NDO_CHECK_STATUS(rig.Commit(Intent()));
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 9000)));
  rig.Evaluate();
  NDO_CHECK_STATUS(rig.Observe(Seen(2, 1500)));
  rig.Evaluate();
  rig.Evaluate();
  NDO_CHECK_EQ(rig.Live().size(), std::size_t{1});
  NDO_CHECK_STATUS(rig.Observe(Seen(3, 1500)));
  rig.Evaluate();
  NDO_CHECK_EQ(rig.Live().size(), std::size_t{0});
}

NDO_TEST(ConfirmationsStartOverWhenTheDriftIsSeenAgain) {
  Rig rig([](ndo::ObservatoryConfig& config) { config.policy.resolution_confirmations = 3; });
  NDO_CHECK_STATUS(rig.Commit(Intent()));
  std::uint64_t sequence = 0;
  for (const std::int64_t mtu : {9000, 1500, 9000}) {
    NDO_CHECK_STATUS(rig.Observe(Seen(++sequence, mtu)));
    rig.Evaluate();
  }
  NDO_CHECK_EQ(rig.Only().resolution_confirmations, 0u);
}

NDO_TEST(GroupOutlivesOneOfItsMembers) {
  Rig rig;
  auto intent = MakeIntent("switch/1", 4);
  for (const char* port : {"port/1", "port/2", "port/3"}) {
    AddIntentObject(intent, port, "mtu", Number(1500));
  }
  NDO_CHECK_STATUS(rig.Commit(intent));
  for (std::uint64_t sequence = 1; sequence <= 2; ++sequence) {
    auto snapshot = MakeSnapshot("collector/a", "switch/1", sequence, FixedTime(1000));
    for (const char* port : {"port/1", "port/2", "port/3"}) {
      const bool right = sequence == 2 && std::string(port) == "port/1";
      AddObservedObject(snapshot, port, "mtu", Number(right ? 1500 : 9000));
      AddObservedObject(snapshot, port, "@applied-generation", Number(3));
    }
    NDO_CHECK_STATUS(rig.Observe(snapshot));
    rig.Evaluate();
  }
  const auto live = rig.Live();
  NDO_CHECK_EQ(live.size(), std::size_t{2});
  const auto groups = rig->CollectReportInputs(ndo::ReportSpec{}).value().groups;
  NDO_CHECK_EQ(groups.size(), std::size_t{1});
  for (const auto& finding : live) {
    NDO_CHECK(!groups.empty() && finding.group == groups.front().id);
  }
}

NDO_TEST(EvaluationBeyondTheGroupEnvelopeChangesNothing) {
  Rig rig([](ndo::ObservatoryConfig& config) { config.limits.max_groups = 1; });
  for (const char* target : {"switch/1", "switch/2"}) {
    NDO_CHECK_STATUS(rig.Commit(Intent(4, target)));
    auto snapshot = Seen(1, 9000, target);
    AddObservedObject(snapshot, "port/1", "@applied-generation", Number(3));
    NDO_CHECK_STATUS(rig.Observe(snapshot));
  }
  const auto revision = rig->Stats();
  NDO_CHECK(!rig->EvaluateAt(rig.clock, true).ok());
  NDO_CHECK_EQ(rig->Stats().findings, std::size_t{0});
  NDO_CHECK_EQ(rig->Stats().timeline_entries, revision.timeline_entries);
}

NDO_TEST(GlobalTimelineIsBoundedForEveryWriter) {
  Rig rig([](ndo::ObservatoryConfig& config) { config.limits.max_global_timeline_entries = 4; });
  for (std::uint64_t generation = 1; generation <= 10; ++generation) {
    NDO_CHECK_STATUS(rig.Commit(Intent(generation)));
  }
  NDO_CHECK_EQ(rig->Stats().timeline_entries, std::size_t{4});
}

NDO_TEST(TimelineOfAFindingIsBoundedAlsoWhenItIsGrouped) {
  Rig rig([](ndo::ObservatoryConfig& config) {
    config.limits.max_timeline_entries_per_finding = 1;
  });
  NDO_CHECK_STATUS(rig.Commit(Intent(4)));
  auto snapshot = Seen(1, 9000);
  AddObservedObject(snapshot, "port/1", "@applied-generation", Number(3));
  NDO_CHECK_STATUS(rig.Observe(snapshot));
  rig.Evaluate();
  NDO_CHECK_EQ(rig.Only().timeline.size(), std::size_t{1});
}
