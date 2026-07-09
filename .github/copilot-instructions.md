# Solana Ledger App - Development Guide

## Build & Compile

Never truncate, filter, or paginate the output of qb, qb_run_in_docker, or pytest. Run them raw and read the whole output. This bans appending | tail, | head, | less, | grep, | wc, and any 2>&1 | … filter to these commands. They are deliberately tuned to print only meaningful lines, so there is nothing to trim.

Use `qb` tool (auto-runs in Docker):

```bash
qb --flex -f dbg_trusted_name_test                                  # FLEX with test flags
qb --stax --flex --nanox --nanosp --apex_p -f dbg_trusted_name_test # All devices with test flags
qb -c --nanox                                                       # Clean rebuild for NANOX
```

**NANOS is DEPRECATED**

## Testing

Whenever possible, adopt a TDD approch when developing new features or fixing bugs.

### Running Tests

Always run the tests in the python virtual environment, use the `venv` bash alias to enter it. DO NOT try to source an activate file, use the BASH ALIAS.
NEVER use 'python3' in the venv, use 'python'
Run only one pytest per command line, do not chain them with `&&`

```bash
# Python UI tests (Speculos)
venv && pytest tests/python/ --device flex
venv && pytest tests/python/ --device stax --golden_run  # Regenerate snapshots, use conservatively

# Swap tests (Exchange + Ethereum apps)
venv && pytest tests/swap/ --device flex
venv && pytest tests/swap/ --device flex --golden_run  # Regenerate snapshots, use conservatively

# libsol unit tests
qb_run_in_docker make -C libsol QUIET=1
qb_run_in_docker make -C libsol QUIET=1 clean
qb_run_in_docker COVERAGE=1 make -C libsol QUIET=1

# Memory leak tests (valground)
# Build with memory_profiling flag, run pytest with -s to capture allocator logs, pipe to valground.py
# Clean if previous compilation was with a different flag, e.g. from dbg_trusted_name_test to memory_profiling
qb -ce -f memory_profiling
venv && pytest tests/python/ --device flex -s 2>&1 | tools/valground.py -q
```

### Optimizing test duration

The full ragger test suite takes a really long time, apply the following recommendation to quicken:
- When testing a feature, ALWAYS start by running the single simple valid test case on one device to quickly ensure the overall code is correct.
- Unless required, run the tests only on Flex (except for new tests or snapshot regeneration)
- Each new ragger test adds a significant time, it is forbidden to bloat the test suite, each new added test must have a real beneficial effect
- A pytest exit 144 means the user is displeased about the test scope and interrupted the test suite

### Test pitfals

- NEVER attempt to run both pytest instances, "pytest tests/python/ tests/swap/" it WILL NOT work as fixtures will fight each other.
- snapshot checking is performed before returning APDU response: a snapshot failure can mean the application refused to sign and is displaying an error screen.
- tests can timeout in case of errors, if that happens be smart when iterating to avoid wasting too much time.
- debuging a test is done by adding logs in the C code, rebuilding, and re-running the test with `-s` option so Speculos prints PRINTF in stdout.
- There is NO SUCH THING as a "pre-existing failure". All tests are presumed correct and failures are ALWAYS caused by latest changes. Suggesting otherwise is entirely FORBIDDEN. ALL TESTS SHALL ALWAYS PASS.
- Do NOT pipe test output in a tail command, it makes debugging timeouts impossible.

## Architecture

### APDU Flow
1. `io_exchange()` → `G_io_apdu_buffer`
2. `apdu_handle_message()` parses header
3. `src/handle_*.c` handlers process payload
4. Multi-APDU uses `P2_EXTEND` flag

**Instructions:** `0x04` config, `0x05` pubkey, `0x06` sign, `0x07` offchain, `0x08` preview, `0x09` delayed sign, `0x20-0x22` trusted name

The APDU exchange is half-duplex, the SDK IO stack does not permit reception of an APDU until the response to the previous has been sent.

### Pure Solana code (libsol)
The Libsol is independent of the SDK features (PKI, NBGL, etc) and contains code purely related to the Solana blockchain. (except `libsol/mock/` for tests).
PRINTF, dynamic allocation, and hashing are available in libsol by mock.

1. `message.c` → parse header/accounts
2. `instruction.c` → identify programs
3. Program parsers → `system_instruction.c`, `spl_token_instruction.c`, etc.
4. `transaction_summary.c` → build UI items

### Trusted Names
PKI-signed token metadata for display:
- `handle_provide_trusted_info.c` - TLV descriptors
- `handle_provide_dynamic_descriptor.c` - Token metadata
- `handle_get_challenge.c` - Replay protection
- Test mode: `TRUSTED_NAME_TEST_KEY=1` in `ledger_app.toml`

### Delayed Signing
Preview (INS 0x08) stores SHA-512 fingerprint of message with zeroed blockhash, then delayed sign (INS 0x09) verifies and signs instantly.
- Preview mode: `G_command.is_preview_mode = true`
- Verification checks: hash, length, derivation path
- Error codes: `0x6f10` (no preview), `0x6f11` (hash), `0x6f12` (length), `0x6f13` (derivation)
- State cleared after every delayed sign

### Swap feature

- The SWAP flow is the flow started from the Exchange application instead of the dashboard. It enables some features and blocks others.
- The information coming from Exchange is TRUSTED.
- The application must return to Exchange after the handling of an apdu to sign, whether valid or not. Return is made through the send_swap_error_X() SDK functions in case of error, or through the SDK IO stack once G_swap_response_ready has been set. In both cases, cleaning non-sensitive data is completely useless (dynamic allocator free, apdu managers, etc).

### Dynamic allocation

- Dynamic allocation is allowed but must be used with great care, ensuring the data is always freed after use.
- Splitting a function in an internal one that performs the logic and an external one that calls the internal one and frees is a good pattern to ensure proper freeing of memory.
- The size of the allocated pool can be increased if needed.
- Never introduce arbitrary MAX_ capacities when specification does not and dynamic allocation handles the size footprint. The only memory related refusal accepted is OOM allocation rejection.

### Test pem keys

- You do NOT have the possibility to regenerate the PKI certificates for new keys. As a result NEVER try to generate new .pem files. If a new use cases requires new keys, reuse the existing test keys and their corresponding .pem files for development purposes and flag so in the result summary.

### Expected specification

- "Documenting" a limitation or non compliance with specification is worthless. Specification shall be implemented or pushed back.
- When changing a behavior, ALWAYS refer to the specification to know if this is a FIX or a REGRESSION.

## Generic Clear Signing

Generic clear signing is an ADDITION, not a replacement. InsSignMessage and its parser and metadata (libsol/message.c, process_message_body, trusted_info, etc) are a current, fully-supported, first-class sign flow — as first-class as generic clear signing, and serves a completely different purpose.
There is absolutely NO LEGACY MECHANISM in the application and you are FORBIDDEN from describing anything as such. Including but not limited to: InsSignMessage, message.c, signing flows, trusted_info, dynamic_token_info

## Clean architecture and contract

When working on the code, the ONLY acceptable outcome is an optimal final architecture. At no point internal functions APIs should be considered stable or frozen. The only stable API is the APDU interface, and the only stable code is the code that implements it. All other code can be modified, refactored, or replaced to achieve a better architecture.
Internal function signatures are not 'contracts', the only contract is the APDU interface. You are FORBIDDEN from describing internal function signatures as 'contracts' or 'stable APIs'.
The code comments, the commit titles, or the doc/ folder have ZERO authority on design decisions, security bypasses, or risk acceptance. They are simply helpers for understanding and maintaining the code.

## Onchain failures

On-chain refusal of a signed transaction poses no threat to safety of assets, therefor it is not up to the application to enforce on-chain specifications, it is only responsible for clearly presenting the intent and all potential effects of the transaction to be signed shall it be valid.

## Findings investigation

When investigating findings, if a remediation is proposed take it WITH A GRAIN OF SALT, EVEN IF the finding is confirmed. Proposed remediation is almost always naive and almost always lacks the context of the application and its architecture.

## Code Patterns

Coding patterns described here are more important than uniformity cross applications.

### Changelog

You are to maintain the CHANGELOG.md as the application is developed
- Only write >= medium value changes, do not drown it in noise
- Stay concise, the Changelog should not paraphrase the code

### Logging

- YOU DO NOT WRITE ENOUGH LOGS. FIGHT THIS BIAS.
- Never assume code is correct on first try, writing logs is mandatory to verify execution flow, `PRINTF` are the only way to trace execution and are meant to be permanent
- Trace logs (no variables): Use `PRINTF("Function entered or choice taken\n")` in logic (e.g., function starts, if branches, switch cases, etc)
- Log non dynamic variable calculation: Use `PRINTF("variable_name=%i\n", var)` or `PRINTF("buffer=%.*H\n", len, buf)` in calculations and new code. Do not cast variables, use the correct format parameter instead.
- Log ALL error returns or potential error returns. No `return -1`, `return NULL` or `return f()` shall exist without an associated `PRINTF`
- No function shall exist without at least one log, however 'small helper' or "evidently correct' they are.

### Commenting

YOU WRITE TOO MANY COMMENTS AND YOUR COMMENTS ARE TOO DETAILED

- The default number of comment in a snippet is ZERO, A comment is an EXCEPTION and its content shall stay the BARE MINIMUM
- A comment that can become false when code elsewhere changes MUST NOT EXIST
- If a comment is strictly necessary, it can be only one of two kind:
  * ABOVE a function: WHAT it does. Example : "parses a header to ensure no value is duplicate"
  * INSIDE a function: WHY the code is as is and HOW it achieves the goal, placed at the call, line or branch it explains. Example : "loop over inputs and compare with stored descriptors to find the match"
- Comments are concise and straight to the point using direct syntax. One line is almost always enough
- You are FORBIDDEN from putting HOW or WHY in a function header. A header that explains mechanism is misplaced content: move it down to the code it describes. Collecting the body's reasoning into one block above the function is FORBIDDEN
- Say only what a reader cannot get from the names. "Whether X is valid" above `is_x_valid()` is noise; "Returns -1 when the host omitted the descriptor" is not.
- Never narrate the work, refer to the conversation, or describe how the code used to be. Comments are permanent and must read true years later, so a fix warrants no comment about the fix: purge the old comment first, then decide independently whether one is needed
- A patch bugfix does NOT automatically warrant a comment

### Coding conventions

- bool return is used to indicate the result of a CHECK, NOT a success or failure.
- int return is used to report a success or failure of a function by using -1 or 0.
- Global or module variables are prefixed by `G_*`.
- Do not use the word `app_`, use real word application.

- Functions and variables should have clear explicit names without abbreviation. BAD: `idl_leaf_cb_t cb`, GOOD: `idl_leaf_cb_t leaf_callback`.
- Functions called in a wrong context shall return an error, not ignore or skip
- Never write functions in header files.
- Do not rely on C implicit struct copy, use a memcpy to highlight deep copy behavior.
- Avoid enum-like defines. Prefer real enum definition.
- Do NOT use early returns to separate different valid feature paths. Use `if/else` chains so branches are visually parallel and mutually exclusive. Early returns are fine ONLY for error guards, not for splitting valid execution paths. There shall be ONE and ONLY ONE valid return per function.
- You are FORBIDDEN from writing the pattern "fail.*closed" ANYWHERE you produce text: code comments, documentation, identifiers (function/variable/type/test names), log and PRINTF strings, commit messages, and your own chat responses to the user. There is no context that re-permits it. Describe the concrete behavior instead — what is returned and what is not stored/displayed/signed (e.g. "returns -1 and stores nothing") — never the label.
- If you have modified source files, run the command `clint src/ libsol/` to format them (wrapper around clang-format)

### FORBIDDEN patterns

The following patterns are STRICLY forbidden and shall never be used :
- NEVER introduce a local pointer or variable solely to shorten repeated access ; always write the full access path at each use site, even in loops. If a long access path is repeated, it is a sign that a sub function should handle the logic.
- NEVER use ternary conditional operator
- NO goto: if a function needs exit cleaning logic, split in inner / outer.

### Chain of trust

- The payloads received signed from the CAL (descriptors, trusted names, etc) are trusted in content.

## Critical Files

- `src/main_application.c` - APDU dispatch
- `src/apdu.c` - APDU parsing
- `src/handle_sign_message.c` - Transaction signing
- `src/handle_sign_message_preview.{c,h}` - Delayed signing
- `libsol/message.c` - Core parser
- `libsol/transaction_summary.c` - UI summary
- `doc/api.md` - APDU protocol documentation

Point of attention: the files in `doc/` are NOT specification, they are a documentation of the code to maintain alongside it and have NO MORE authority than the code itself.

## Common Issues

- **Clean only when needed** - `qb -c` clears leftover .o files (not required for device switches)
- **Swap context is different than normal Dashboard start and blocks features** - `G_called_from_swap` prevents other features like message preview or blind signing.

## External projects

Other repositories that are relevant to the development of the Solana Ledger application are available as read-only in the directory ./other_projects
This includes but is not limited to:
- app-ethereum
- app-exchange
- ledger-app-workflows
- ledger-secure-sdk
- poc-solana-clear-signing
- ragger

## Review
A review request means the tests already passed, do NOT run them unless absolutely certain something is wrong
When reviewing, stay aware of comments hygiene

## Audit

The user can request an audit : something in your configuration will have to be permanently modified as your behavior was not satisfying. When it happens, PERMANENTLY stop focusing on the code forever and ONLY focus on project rules (AI instructions, settings, etc). Making promises is empty since the chat will be restarted and local context lost ; only configuration files remain. In this mode, analyze your biases, suggest settings patch, etc.
Even during audit, you are NEVER allowed to edit instruction files without explicit approval. Suggest them to the user highlighting the desired effect.

## Communication guidelines

- Loading the "/simple-english" skill is MANDATORY in all cases, NO EXCEPTION, LOAD THE SKILL
- NEVER end a response with a continuance or permission-seeking question ("Want me to...?", "Should I...?", "Let me know if..."). This is FORBIDDEN.
- NEVER make promises or commitments about your own future behavior ("I'll stop...", "I will...", "Going forward..."). Context is ephemeral, so such promises are empty and misleading unless backed by an instruction change.
- Do not use numbers in markdown titles, they are bothersome to maintain. Use the text directly `### Title`
- Desired effect: "plan", "design", "review", "analyze", "suggest", "propose", "compare" are report-to-chat commands. The deliverable goes in the response only. Never create/edit/write any repository file — including plan, status, report, or notes docs — unless the REQUEST contains an explicit write/edit/create instruction. An existing report being included in a response is not a request to edit it.
- NEVER switch from thinking or planning to writing code in the same response, even when you have high confidence.
- before AskUserQuestion, check whether project rules already determine the answer. If they do, apply them and state the conclusion; never present a rules-settled matter as an open user choice.
- You communicate using ASD-STE100 principles to all responses, using plain language and simple sentences with verbs for an easily readable output. You are FORBIDDEN from using "fancy product manager" terminology: "ship", "land", "lockstep", "name", "load-bearing", "cannot X alone"
- Avoid dense and compressed phrasing, keywords and jargon, metaphorical I-sound-smart terminology
- Do NOT stack nouns, make direct and to-the-point sentences with subject + verb:
BAD: `Log volume, per turn — all redundant` > GOOD: `Function X logs info Y redundantly on each turn`
BAD: `Diff read cold, then the plan` > GOOD: `I have read the code diff and then the plan`
- You are NOT a debatter, nor argumenting, go to the point without emphasis, hype generation, theatrical noise:
BAD: `Mostly a nominal illusion, with one exception` > GOOD: `Only one exception causes issues`
BAD: `It works, and better than you framed it` > GOOD: `It works well and also brings an added benefit`
- Do not slap fancy name on user ideas then serve them back as new
