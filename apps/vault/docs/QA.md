# Sui Wallet QA Test Plan

This document provides step-by-step instructions for testing the Sui wallet functionality in the Xous Vault application.

## Table of Contents
- [Prerequisites](#prerequisites)
- [Environment Setup](#environment-setup)
- [Test Cases](#test-cases)
  - [TC1: Create New Wallet](#tc1-create-new-wallet)
  - [TC2: View Wallet Address](#tc2-view-wallet-address)
  - [TC3: Configure Network](#tc3-configure-network)
  - [TC4: View Gas Objects](#tc4-view-gas-objects)
  - [TC5: Sign Message](#tc5-sign-message)
  - [TC6: Transfer SUI (Happy Path)](#tc6-transfer-sui-happy-path)
- [Troubleshooting](#troubleshooting)
- [Success Criteria](#success-criteria)

---

## Prerequisites

### Software Requirements
- Rust toolchain (stable)
- Sui CLI tools (for transaction submission)
- Git

### Build Requirements
```bash
cd /home/pacific/github.com/betrusted-io/xous-core/apps/vault

# Build vault with crypto-wallet features
cargo build --features crypto-wallet,hosted
```

### Sui CLI Installation
```bash
# Install Sui CLI (required for submitting transactions)
cargo install --locked --git https://github.com/MystenLabs/sui.git --branch mainnet sui
```

### Testnet Tokens
You'll need SUI testnet tokens for testing. Get them from:
- Faucet: https://faucet.testnet.sui.io

---

## Environment Setup

### Step 1: Build the Vault Application
```bash
cd /home/pacific/github.com/betrusted-io/xous-core/apps/vault
cargo build --features crypto-wallet,hosted
```

**Expected Output:**
```
   Compiling vault v0.1.0
    Finished dev [unoptimized + debuginfo] target(s) in X.XXs
```

### Step 2: Run the Application
```bash
cargo run --features crypto-wallet,hosted
```

**Expected Output:**
- Vault application launches in hosted mode
- Main menu displays with F1-F4 options

### Step 3: Prepare Test Data
Create a text file with test recipient addresses:
```bash
# Create test-addresses.txt
echo "0x0000000000000000000000000000000000000000000000000000000000000001" > test-addresses.txt
```

---

## Test Cases

## TC1: Create New Wallet

### Objective
Verify that users can create a new Sui wallet with BIP39 mnemonic.

### Steps

1. **Launch Vault**
   ```bash
   cargo run --features crypto-wallet,hosted
   ```

2. **Navigate to Crypto Mode**
   - Press `F4` key

3. **Create New Entry**
   - Press `SELECT` button to open menu
   - Navigate to "Add New" using arrow keys
   - Press `ENTER`

4. **Select Wallet Type**
   - Navigate to "Crypto Wallet"
   - Press `ENTER`

5. **Enter Wallet Name**
   - Type: `Test Sui Wallet`
   - Press `ENTER`

6. **Select Mnemonic Length**
   - Select: `12 words (128-bit)`
   - Press `ENTER`

7. **Record Mnemonic**
   - **CRITICAL**: Write down all 12 words displayed
   - Example: `abandon amount betray crane deputy device enable fantasy grape height interest jealous`
   - Press `ENTER` after recording

8. **Set Password**
   - Enter password: `TestPassword123!`
   - Press `ENTER`

9. **Confirm Password**
   - Re-enter password: `TestPassword123!`
   - Press `ENTER`

### Expected Results
- ✅ Success message: "Wallet Created!"
- ✅ Wallet appears in Crypto wallet list
- ✅ Wallet name displays as "Test Sui Wallet"

### Pass Criteria
- [ ] Wallet created without errors
- [ ] 12-word mnemonic displayed
- [ ] Password accepted
- [ ] Wallet visible in list

---

## TC2: View Wallet Address

### Objective
Verify that users can view their Sui address.

### Steps

1. **Select Wallet**
   - Navigate to "Test Sui Wallet" in crypto list
   - Press `SELECT` button

2. **Open Wallet Menu**
   - Navigate to "View Addresses"
   - Press `ENTER`

3. **Enter Password**
   - Type: `TestPassword123!`
   - Press `ENTER`

4. **View Address**
   - Address should display
   - Derivation path shown: `m/44'/784'/0'/0'/0'`

5. **Record Address**
   - Copy the Sui address (starts with `0x`)
   - Example format: `0x8e3b8c4d9f1a2b5c6e7d8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9`
   - Save to `test-wallet-address.txt`

### Expected Results
- ✅ Address displays (66 characters, starts with `0x`)
- ✅ Derivation path: `m/44'/784'/0'/0'/0'`
- ✅ Network: Sui Mainnet (default)

### Pass Criteria
- [ ] Address displayed correctly
- [ ] Address is 66 characters (0x + 64 hex chars)
- [ ] Derivation path matches Sui standard
- [ ] Can copy address for external use

---

## TC3: Configure Network

### Objective
Verify network switching to Testnet for testing.

### Steps

1. **Open Wallet Menu**
   - Select "Test Sui Wallet"
   - Press `SELECT`

2. **Navigate to Configure RPC**
   - Navigate to "Configure RPC"
   - Press `ENTER`

3. **Select Testnet**
   - Current network shown: `Mainnet`
   - Navigate to `Testnet`
   - Press `ENTER`

4. **Confirm Network Change**
   - Success message displayed
   - Endpoint shown: `https://fullnode.testnet.sui.io:443`

### Expected Results
- ✅ Network changed to Testnet
- ✅ Preference saved to PDDB
- ✅ Future operations use Testnet

### Pass Criteria
- [ ] Network switches without error
- [ ] Testnet endpoint confirmed
- [ ] Setting persists across restarts

---

## TC4: View Gas Objects

> **Build feature:** on-device sends and "View Gas Objects" (the device fetching from the network over Wi-Fi and broadcasting itself) are only in builds with `crypto-wallet-net` (`hosted: `--features crypto-wallet-net,hosted``). The default `crypto-wallet` build leaves out the HTTPS stack; the browser extension does the network work and the device reviews and signs over USB.

### Objective
Verify gas object fetching from Sui network.

> **Note**: A JSON deserialization bug was found and fixed on Oct 15, 2025 at 10:30 AM. If you encounter "missing field `has_next_page`" error, ensure you're using the latest build with the serde rename fixes.

### Prerequisites
- Wallet address from TC2
- Testnet tokens (get from faucet)

### Steps

1. **Get Testnet Tokens**
   ```bash
   # Replace with your actual address from TC2
   export WALLET_ADDRESS="0x8e3b8c4d9f1a2b5c6e7d8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9"

   curl --location --request POST 'https://faucet.testnet.sui.io/gas' \
     --header 'Content-Type: application/json' \
     --data-raw "{
       \"FixedAmountRequest\": {
         \"recipient\": \"$WALLET_ADDRESS\"
       }
     }"
   ```

2. **Wait for Transaction**
   - Wait ~30 seconds for transaction to finalize

3. **View Gas Objects in Vault**
   - Select wallet, press `SELECT`
   - Navigate to "View Gas Objects"
   - Press `ENTER`

4. **Enter Password**
   - Type: `TestPassword123!`
   - Press `ENTER`

5. **Wait for RPC Call**
   - Message: "Fetching gas objects from Testnet..."
   - Wait for response

6. **Review Gas Objects**
   - List of gas objects displayed
   - Each showing:
     - Object ID (shortened)
     - Balance in SUI
     - Balance in MIST
   - Total balance shown at bottom

### Expected Results
- ✅ At least 1 gas object found
- ✅ Balance: ~1.0 SUI (1,000,000,000 MIST)
- ✅ Total balance displayed correctly

### Pass Criteria
- [ ] RPC call succeeds
- [ ] Gas objects listed
- [ ] Balances display correctly in both SUI and MIST
- [ ] Total balance matches sum of objects

### Sample Expected Output
```
Found 1 gas object(s):

1. Object: 0x1234...abcd
   Balance: 1.000000000 SUI
   (1000000000 MIST)

Total Balance: 1.000000000 SUI
(1000000000 MIST)
```

---

## TC5: Sign Message

### Objective
Verify Ed25519 message signing functionality.

### Steps

1. **Open Sign Message**
   - Select wallet, press `SELECT`
   - Navigate to "Sign Message"
   - Press `ENTER`

2. **Enter Test Message**
   - Type: `Hello Sui Network! Testing signature feature.`
   - Press `ENTER`

3. **Enter Password**
   - Type: `TestPassword123!`
   - Press `ENTER`

4. **View Signature**
   - Message displayed
   - Signature displayed (hex format, starts with `00`)
   - Signer address displayed

5. **Record Signature**
   - Copy signature for verification
   - Save to `test-signature.txt`

### Expected Results
- ✅ Signature generated (130 hex characters)
- ✅ Signature starts with `00` (Ed25519 flag)
- ✅ Signer address matches wallet address

### Pass Criteria
- [ ] Message signed successfully
- [ ] Signature is valid hex string
- [ ] Signature format correct (Ed25519)
- [ ] Signer address matches wallet

---

## TC6: Transfer SUI (Happy Path)

### Objective
Verify end-to-end SUI transfer transaction creation and signing.

> **Note**: A digest encoding bug was found and fixed on Oct 15, 2025 at 19:15. If you encounter "Invalid gas digest" error, ensure you're using the latest build with the base58 digest decoding fix.

### Prerequisites
- Wallet with gas objects (from TC4)
- Recipient address (use test address or create second wallet)

### Steps

#### Part 1: Prepare Recipient Address

**Option A: Use Test Address**
```bash
# Use Sui CLI to get a test address
sui client new-address ed25519
# Copy the address shown
```

**Option B: Create Second Wallet in Vault**
- Repeat TC1 with name "Recipient Wallet"
- Note the address from TC2

#### Part 2: Execute Transfer

1. **Open Transfer Menu**
   - Select "Test Sui Wallet"
   - Press `SELECT`
   - Navigate to "Transfer SUI"
   - Press `ENTER`

2. **Enter Recipient Address**
   - Prompt: "Recipient address (0x...):"
   - Paste recipient address from Part 1
   - Press `ENTER`

3. **Enter Transfer Amount**
   - Prompt: "Amount (e.g., 1.5):"
   - Type: `0.1` (transfer 0.1 SUI)
   - Press `ENTER`

4. **Enter Password**
   - Prompt: "Enter password to unlock wallet:"
   - Type: `TestPassword123!`
   - Press `ENTER`

5. **Wait for Transaction Build**
   - Message: "Fetching gas objects from Testnet..."
   - Message: "Building transaction..."
   - System automatically:
     - Fetches gas objects
     - Selects gas object with sufficient balance
     - Fetches gas price from RPC
     - Builds programmable transaction

6. **Review Transaction**
   - Transaction details displayed:
     ```
     REVIEW TRANSACTION
     ═══════════════════

     From: 0x8e3b8c4d... (your address)
     To:   0xabcd1234... (recipient)
     Amount: 0.1 SUI
     (100000000 MIST)

     Gas Budget: 10000000 MIST
     Gas Price: 1000 MIST
     Network: Testnet

     ⚠ WARNING: Review carefully!
     Transactions are irreversible.

     Type 'yes' to sign:
     ```

7. **Confirm Transaction**
   - Type: `yes`
   - Press `ENTER`

8. **Wait for Signing**
   - Message: "Signing transaction..."
   - Signature generated using Ed25519

9. **Record Transaction Data**
   - Transaction displayed:
     ```
     Transaction Signed!
     ══════════════════

     Transfer: 0.1 SUI
     To: 0xabcd1234...

     Transaction (base64):
     AAACAAgQJfPGC... (long base64 string)

     Signature (base64):
     AEoOdWE8Y4Nj... (long base64 string)

     Submit to Testnet network via:
     sui client execute-signed-tx
     ```

10. **Copy Transaction Data**
    - Copy transaction base64 to `tx-bytes.txt`
    - Copy signature base64 to `tx-sig.txt`

#### Part 3: Submit Transaction

1. **Submit via Sui CLI**
   ```bash
   # Read the base64 values
   TX_BYTES=$(cat tx-bytes.txt)
   SIG=$(cat tx-sig.txt)

   # Submit to Testnet
   sui client execute-signed-tx \
     --tx-bytes "$TX_BYTES" \
     --signatures "$SIG"
   ```

2. **Wait for Confirmation**
   - Transaction hash displayed
   - Effects shown (success/failure)

3. **Verify Transaction**
   ```bash
   # Get transaction digest from output
   export TX_DIGEST="<digest-from-output>"

   # Query transaction
   sui client transaction-block $TX_DIGEST
   ```

4. **Check Recipient Balance**
   ```bash
   # Replace with recipient address
   export RECIPIENT="0xabcd1234..."

   # Check balance
   sui client gas --address $RECIPIENT
   ```

### Expected Results

#### Transaction Review Screen
- ✅ Sender address matches wallet
- ✅ Recipient address matches input
- ✅ Amount: 0.1 SUI (100,000,000 MIST)
- ✅ Gas budget: 10,000,000 MIST (~0.01 SUI)
- ✅ Network: Testnet

#### Transaction Signing
- ✅ Transaction signed successfully
- ✅ Base64-encoded transaction output
- ✅ Base64-encoded signature output

#### Blockchain Submission
- ✅ Transaction submitted successfully
- ✅ Transaction status: Success
- ✅ Recipient receives 0.1 SUI
- ✅ Sender balance decreased by ~0.11 SUI (0.1 + gas)

### Pass Criteria
- [ ] Transaction builds without error
- [ ] All transaction details display correctly
- [ ] Amount in both SUI and MIST correct
- [ ] Gas object auto-selected successfully
- [ ] Transaction signs successfully
- [ ] Output in base64 format
- [ ] Transaction submits via Sui CLI
- [ ] Transaction succeeds on-chain
- [ ] Recipient receives correct amount
- [ ] Sender balance decreases correctly

### Sample Successful Output
```
Transaction Digest: 8kJ3m9nQpL7vR2sT4u...
Status: Success

Effects:
  Created Objects: 1
  Mutated Objects: 2
  Gas Used: 1,234,567 MIST

Balance Changes:
  - 0x8e3b... (sender): -110,000,000 MIST
  + 0xabcd... (recipient): +100,000,000 MIST
```

---

## Error Cases to Test (Optional)

### E1: Insufficient Balance
**Steps:**
1. Attempt transfer of 100 SUI (more than available)
2. Expected: Error message "Insufficient balance"

### E2: Invalid Recipient Address
**Steps:**
1. Enter invalid address: `not_an_address`
2. Expected: Error message "Invalid address format"

### E3: Wrong Password
**Steps:**
1. Enter incorrect password
2. Expected: Error message "Wrong password"

### E4: Network Issues
**Steps:**
1. Disconnect network
2. Attempt to view gas objects
3. Expected: Error message "Network error" or "RPC call failed"

---

## Troubleshooting

### Issue: "No gas objects found"
**Solution:**
1. Verify network is set to Testnet (not Mainnet)
2. Get testnet tokens from faucet
3. Wait 30-60 seconds after faucet request
4. Retry "View Gas Objects"

### Issue: "Failed to fetch gas objects"
**Possible Causes:**
- Network connectivity issue
- RPC endpoint down
- Invalid address

**Solution:**
1. Check internet connection
2. Try switching network and back
3. Verify address is correct (starts with 0x, 66 chars)

### Issue: "Insufficient balance for transfer"
**Solution:**
1. Check current balance in "View Gas Objects"
2. Ensure amount + gas (~0.01 SUI) < total balance
3. Request more tokens from faucet if needed

### Issue: "Transaction build failed"
**Possible Causes:**
- Invalid gas object data
- Network mismatch
- RPC error

**Solution:**
1. Retry after a few seconds
2. Check network setting matches gas objects
3. View gas objects to refresh data

### Issue: "Transaction submission failed"
**Possible Causes:**
- Invalid signature
- Transaction expired
- Invalid base64 encoding

**Solution:**
1. Verify base64 strings copied correctly (no line breaks)
2. Re-generate transaction (don't reuse old ones)
3. Check Sui CLI version compatibility

---

## Success Criteria

### Overall Test Suite Success
For the test suite to be considered passing:

- [ ] **TC1**: Wallet creation works (100% pass rate)
- [ ] **TC2**: Address viewing works (100% pass rate)
- [ ] **TC3**: Network switching works (100% pass rate)
- [ ] **TC4**: Gas object fetching works (100% pass rate)
- [ ] **TC5**: Message signing works (100% pass rate)
- [ ] **TC6**: Transfer SUI works (100% pass rate)

### Critical Features
The following MUST work for production readiness:

1. ✅ Wallet creation with BIP39 mnemonic
2. ✅ Password-based seed encryption/decryption
3. ✅ Correct Sui address derivation (m/44'/784'/0'/0'/0')
4. ✅ RPC integration (gas objects, gas price)
5. ✅ Transaction building (programmable transactions)
6. ✅ Ed25519 transaction signing
7. ✅ Base64 output for external submission

### Performance Benchmarks
- Wallet creation: < 5 seconds
- Address derivation: < 1 second
- Transaction signing: < 2 seconds
- RPC calls: < 5 seconds (network dependent)

---

## Test Report Template

```markdown
# Sui Wallet QA Test Report

**Date:** YYYY-MM-DD
**Tester:** [Name]
**Build Version:** [Commit Hash]
**Platform:** Hosted / Precursor

## Test Results

| Test Case | Status | Notes |
|-----------|--------|-------|
| TC1: Create Wallet | ✅ PASS / ❌ FAIL | |
| TC2: View Address | ✅ PASS / ❌ FAIL | |
| TC3: Configure Network | ✅ PASS / ❌ FAIL | |
| TC4: View Gas Objects | ✅ PASS / ❌ FAIL | |
| TC5: Sign Message | ✅ PASS / ❌ FAIL | |
| TC6: Transfer SUI | ✅ PASS / ❌ FAIL | |

## Issues Found

1. [Issue description]
   - Severity: Critical / High / Medium / Low
   - Steps to reproduce:
   - Expected vs Actual:

## Recommendations

[Any recommendations for improvement]

## Sign-off

- [ ] All critical features working
- [ ] Ready for production: YES / NO
- [ ] Signature: _______________
```

---

## Appendix

### A. Test Data

**Test Mnemonic (DO NOT USE IN PRODUCTION):**
```
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about
```

**Expected Sui Address for Test Mnemonic:**
```
0x1a4623343cd42be47d67314fce0ad042f3c82685544bc91d8c11d24e74ba7357
```

### B. Useful Commands

**Check Sui CLI Version:**
```bash
sui --version
```

**Switch Sui CLI to Testnet:**
```bash
sui client switch --env testnet
```

**Get Current Address:**
```bash
sui client active-address
```

**Check Balance:**
```bash
sui client gas
```

**View Transaction:**
```bash
sui client transaction-block <DIGEST>
```

### C. Network Endpoints

| Network | Endpoint |
|---------|----------|
| Mainnet | https://fullnode.mainnet.sui.io:443 |
| Testnet | https://fullnode.testnet.sui.io:443 |
| Devnet  | https://fullnode.devnet.sui.io:443 |

### D. Faucet URLs

- **Testnet Faucet**: https://faucet.testnet.sui.io
- **Devnet Faucet**: https://faucet.devnet.sui.io

---

**Document Version:** 1.0
**Last Updated:** October 15, 2025
**Maintained By:** Vault Development Team
