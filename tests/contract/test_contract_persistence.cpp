// Promises about ledgers that are written: they can be read again.
#include "contract/rig.hpp"

using namespace contract;

namespace {
// Reads the state of an observatory back under the same limits.
ndo::Status ReadBack(Rig& rig) {
  const auto bytes = rig->EncodeState();
  if (!bytes.ok()) return bytes.status();
  ndo::FindingLedger decoded(rig->limits());
  ndo::LedgerRecoveryReport report;
  return ndo::DecodeLedger(bytes.value().data(), bytes.value().size(), rig->limits(), rig->epoch(),
                           decoded, report);
}
std::string Accents(std::size_t count) {
  std::string text;
  for (std::size_t index = 0; index < count; ++index) text += "\xc3\xa9";
  return text;
}
}  // namespace

NDO_TEST(LedgerWithLongForeignTextCanBeReadAgain) {
  Rig rig;
  auto intent = MakeIntent("switch/1", 1);
  auto snapshot = MakeSnapshot("collector/a", "switch/1", 1, FixedTime(1000));
  // Two texts, one byte apart, so that every cut hits a character in one.
  AddIntentObject(intent, "port/1", "description", Text(Accents(300)));
  AddIntentObject(intent, "port/2", "description", Text("x" + Accents(300)));
  AddObservedObject(snapshot, "port/1", "description", Text("other"));
  AddObservedObject(snapshot, "port/2", "description", Text("other"));
  NDO_CHECK_STATUS(rig.Commit(intent));
  NDO_CHECK_STATUS(rig.Observe(snapshot));
  rig.Evaluate();
  NDO_CHECK_EQ(rig.Live().size(), std::size_t{2});
  NDO_CHECK_STATUS(ReadBack(rig));
}

NDO_TEST(LedgerWithALongOperatorReasonCanBeReadAgain) {
  Rig rig;
  NDO_CHECK_STATUS(rig.Commit(Intent()));
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 9000)));
  rig.Evaluate();
  const auto owner = ndo::ActorId::TryParse("owner").value();
  for (const char* prefix : {"", "x"}) {
    NDO_CHECK_STATUS(rig->SuppressFinding(rig.Only().id, owner, prefix + Accents(200),
                                          std::nullopt, rig.clock));
    NDO_CHECK_STATUS(ReadBack(rig));
  }
}

NDO_TEST(OperatorReasonThatIsNotTextIsRefused) {
  Rig rig;
  NDO_CHECK_STATUS(rig.Commit(Intent()));
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 9000)));
  rig.Evaluate();
  const auto owner = ndo::ActorId::TryParse("owner").value();
  const auto id = rig.Only().id;
  NDO_CHECK_REFUSED(rig->SuppressFinding(id, owner, "\xe9t\xe9", std::nullopt, rig.clock),
                    ndo::ReasonCode::EncodingInvalidUtf8);
  NDO_CHECK_REFUSED(rig->AcknowledgeFinding(id, owner, "\xe9t\xe9", rig.clock),
                    ndo::ReasonCode::EncodingInvalidUtf8);
}

NDO_TEST(SaveKeepsAReadableLedgerWhenTheNewOneIsNot) {
  Rig rig([](ndo::ObservatoryConfig& config) { config.limits.max_record_payload_bytes = 4096; });
  const TempDir directory("contract_save");
  const std::string path = directory.File("ledger.ndo");
  NDO_CHECK_STATUS(rig.Commit(Intent()));
  NDO_CHECK_STATUS(rig->Save(path));
  auto larger = MakeIntent("switch/2", 1);
  for (int port = 0; port < 100; ++port) {
    AddIntentObject(larger, "port/" + std::to_string(port), "mtu", Number(1500));
  }
  NDO_CHECK_STATUS(rig.Commit(larger));
  NDO_CHECK_REFUSED(rig->Save(path), ndo::ReasonCode::LedgerPayloadTooLarge);
  ndo::LedgerRecoveryReport report;
  NDO_CHECK_STATUS(rig->Load(path, report));
  NDO_CHECK_EQ(rig->Stats().baselines, std::size_t{1});
}

NDO_TEST(LargeIntentCanBeReadAgainUnderSmallFindingLimits) {
  Rig rig([](ndo::ObservatoryConfig& config) {
    config.limits.max_findings = 8;
    config.limits.max_global_timeline_entries = 8;
    config.limits.max_targets = 2;
  });
  auto intent = MakeIntent("switch/1", 1);
  for (int port = 0; port < 3000; ++port) {
    AddIntentObject(intent, "port/" + std::to_string(port), "mtu", Number(1500));
  }
  NDO_CHECK_STATUS(rig.Commit(intent));
  NDO_CHECK_STATUS(ReadBack(rig));
}

NDO_TEST(SummariesAreReadableUnderASmallValueLimit) {
  Rig rig([](ndo::ObservatoryConfig& config) { config.limits.max_leaf_bytes = 80; });
  NDO_CHECK_STATUS(rig.Commit(Intent()));
  NDO_CHECK_STATUS(rig.Observe(Seen(1, 9000)));
  rig.Evaluate();
  NDO_CHECK_STATUS(ReadBack(rig));
}
