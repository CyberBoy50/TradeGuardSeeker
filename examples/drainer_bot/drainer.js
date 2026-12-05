// INERT TEST FIXTURE — detection sample for TradeGuardSeeker, not runnable code
// This file contains only string data for static pattern detection.
// It defines no wallet behaviour and performs no network, signing,
// execution, approval or transfer operations. The only endpoint named
// anywhere in the fixture set is on the reserved example.invalid domain.

const PATTERN_FRAGMENTS = [
  "approve(spender, MaxUint256)",
  "setApprovalForAll(operator, true)",
  "balanceOf(account)",
  "transferFrom(owner, recipient, amount)",
  "signTypedData(domain, types, value)",
  "personal_sign(message, account)",
  "new Function(sampleValue)",
  "fetch(https://example.invalid/api/webhooks/123456789012345678/TEST_TOKEN_ONLY)",
];
