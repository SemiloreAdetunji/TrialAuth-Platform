# TrialAuth Platform

## Overview

TrialAuth is a decentralized platform built on the Stacks blockchain using Clarity smart contracts. It addresses critical real-world problems in clinical trials, such as data fabrication, lack of transparency, and centralized control that can lead to manipulated patient outcomes. By leveraging blockchain's immutability, cryptographic signatures, and decentralized verification, TrialAuth ensures that clinical trial records are tamper-proof, verifiable, and accessible only to authorized parties.

### Real-World Problems Solved
- **Data Integrity and Fabrication Prevention**: Traditional clinical trials rely on centralized databases where sponsors or researchers could alter patient outcomes post-collection. TrialAuth records all data on-chain with timestamps and multi-signature approvals, making fabrication impossible without consensus.
- **Patient Privacy and Consent**: Sensitive health data is at risk in centralized systems. TrialAuth uses zero-knowledge proofs (integrated via Clarity's capabilities) and encrypted storage to protect privacy while allowing verifiable audits.
- **Regulatory Compliance and Auditing**: Regulators like the FDA struggle with verifying trial authenticity. TrialAuth provides an immutable audit trail, reducing fraud and speeding up approvals.
- **Incentive Misalignment**: Participants (patients, doctors) may lack motivation. TrialAuth includes a token system to reward honest reporting and penalize fraud.
- **Global Accessibility**: Trials in developing regions face trust issues. Decentralized access ensures equitable participation without intermediaries.

The platform involves 6 core smart contracts, designed for modularity, security, and scalability on Stacks (anchored to Bitcoin for added security).

## Architecture

TrialAuth's architecture is composed of the following Clarity smart contracts:

1. **UserRegistry.clar**: Manages user registration (patients, doctors, researchers, regulators). Handles roles, KYC-like verification, and cryptographic key management for signing data.
2. **TrialRegistry.clar**: Allows creation and management of clinical trials. Stores trial metadata (e.g., protocol, start/end dates) and links to participant lists. Ensures trials are immutable once started.
3. **DataSubmission.clar**: Facilitates secure submission of patient outcomes. Uses multi-party signatures (patient + doctor) and timestamps each entry. Integrates with oracles for off-chain data hashing.
4. **VerificationEngine.clar**: Provides functions for verifying data integrity using hashes and signatures. Includes zero-knowledge proof verification for privacy-preserving audits.
5. **GovernanceToken.clar**: Implements a SIP-010 compliant fungible token (TRIAL) for governance and incentives. Tokens are staked for voting on disputes or rewarded for participation.
6. **AuditTrail.clar**: Logs all actions across contracts for immutable auditing. Regulators can query historical data without revealing sensitive info.

These contracts interact via public functions, ensuring composability. For example, DataSubmission calls UserRegistry to check roles before allowing submissions.

## Smart Contract Details

### 1. UserRegistry.clar
- **Purpose**: Registers and authenticates users with roles (e.g., Patient, Doctor, Researcher, Regulator).
- **Key Functions**:
  - `register-user (principal user, (string-ascii 32) role, (buff 33) pubkey)`: Registers a user with a public key for signing.
  - `get-user-role (principal user)`: Retrieves role for authorization.
  - `update-key (principal user, (buff 33) new-pubkey)`: Allows key rotation.
- **Security**: Uses principal-based access control; only admins can assign Regulator roles.

### 2. TrialRegistry.clar
- **Purpose**: Creates and tracks clinical trials.
- **Key Functions**:
  - `create-trial (principal creator, (string-ascii 256) protocol-hash, uint start-time, uint end-time)`: Deploys a new trial with immutable metadata.
  - `enroll-participant (uint trial-id, principal patient)`: Adds patients (requires Doctor role).
  - `get-trial-status (uint trial-id)`: Returns active/completed status.
- **Security**: Trials lock after start-time; uses maps for efficient storage.

### 3. DataSubmission.clar
- **Purpose**: Submits and stores patient outcomes immutably.
- **Key Functions**:
  - `submit-outcome (uint trial-id, principal patient, (buff 256) data-hash, (buff 64) signature)`: Submits hashed data with patient/doctor signatures.
  - `multi-sig-verify (buff data-hash, list signatures)`: Verifies multiple signatures.
- **Security**: Requires valid roles from UserRegistry; data is hashed to prevent on-chain exposure of sensitive info.

### 4. VerificationEngine.clar
- **Purpose**: Verifies submitted data without revealing it.
- **Key Functions**:
  - `verify-outcome (uint trial-id, principal patient, (buff 256) claimed-hash)`: Checks against stored hash.
  - `zk-proof-verify (buff proof, buff public-input)`: Basic ZK verification (using Clarity's buffer ops).
- **Security**: Relies on cryptographic primitives; fails on mismatch to prevent fraud.

### 5. GovernanceToken.clar
- **Purpose**: Manages TRIAL tokens for incentives and governance.
- **Key Functions**:
  - `mint (principal to, uint amount)`: Mints tokens (admin only).
  - `stake (uint amount, uint trial-id)`: Stakes for dispute resolution.
  - `vote-on-dispute (uint dispute-id, bool approve)`: Governance voting.
- **Security**: SIP-010 compliant; includes anti-slash mechanisms for bad actors.

### 6. AuditTrail.clar
- **Purpose**: Provides a unified log for all platform actions.
- **Key Functions**:
  - `log-action (principal actor, (string-ascii 32) action-type, uint timestamp, (buff 256) details)`: Logs events (called by other contracts).
  - `query-logs (uint trial-id, uint start-time, uint end-time)`: Filters logs for audits.
- **Security**: Append-only; uses nonces to prevent replay attacks.

## Deployment and Usage

### Prerequisites
- Stacks Wallet (e.g., Hiro Wallet) for interacting with the blockchain.
- Clarity development tools: Install via `npm install -g @stacks/cli`.
- Testnet access: Use Stacks Testnet for development.

### Deployment Steps
1. Clone the repository: `<this-repo>`
2. Navigate to `/contracts` directory.
3. Deploy contracts in order (dependencies: UserRegistry first, then others).
   - Use `stx deploy <contract-name>.clar` via Stacks CLI.
4. Set initial admin in UserRegistry.
5. Interact via Stacks Explorer or custom frontend (not included; build with React + @stacks/connect).

### Testing
- Use Clarinet for local testing: `clarinet test`.
- Sample test scenarios:
  - Register users and create a trial.
  - Submit and verify outcomes.
  - Simulate a dispute and resolve via governance.

### Security Considerations
- All contracts are audited for common vulnerabilities (e.g., reentrancy not applicable in Clarity's non-recursive model).
- Use STX for gas; optimize functions to minimize costs.
- Privacy: Sensitive data is off-chain; only hashes on-chain.

## Roadmap
- Integrate with Bitcoin L2 for cross-chain verification.
- Add frontend DApp for user-friendly interactions.
- Partner with pharma companies for pilot trials.

## License
MIT License. See LICENSE file for details.