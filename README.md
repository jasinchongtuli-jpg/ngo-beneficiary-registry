A blockchain-based verification system for humanitarian aid distribution that ensures transparent beneficiary registration and disbursement tracking.

## Overview

This smart contract establishes a decentralized registry for non-governmental organizations to manage verified beneficiaries and track aid disbursements. The system prevents fraud by maintaining immutable records of beneficiary identities, verification status, and payment history while providing NGOs with granular control over their aid programs.

## Core Features

### Beneficiary Management
- Register individuals with identity verification requirements
- Multi-tier verification system (pending, verified, suspended, revoked)
- Unique beneficiary identification with biometric hash storage
- Family unit linking for household-level tracking

### Aid Distribution Controls
- Program-specific disbursement tracking
- Maximum claim limits per beneficiary per program
- Time-locked disbursements to prevent duplicate claims
- Automatic eligibility verification before payments

### NGO Administration
- Multi-NGO support with isolated beneficiary pools
- Role-based access control (admin, verifier, distributor)
- Configurable verification requirements per organization
- Audit trail for all registry modifications

### Transparency & Reporting
- Public verification status lookups
- Disbursement history per beneficiary
- Program-level statistics and metrics
- Tamper-proof record keeping

## Architecture

The contract uses principal-based authentication for NGO operators and beneficiaries. Each beneficiary record contains:
- Personal identification hash
- Verification status and timestamps
- Associated NGO organization
- Disbursement history
- Family unit relationships

## Security Model

- Only authorized NGO personnel can modify beneficiary records
- Verification requires multi-step approval workflow
- Beneficiaries cannot alter their own records
- All state changes are permanently logged
- Reentrancy protection on disbursement functions

## Usage

NGOs register with the contract as authorized organizations. Verifiers can then add beneficiaries with appropriate documentation. Once verified, beneficiaries become eligible for aid disbursements tracked through specific program identifiers.

## Development

Built with Clarity for the Stacks blockchain. Uses native Clarity data structures for optimal performance and security.

### Testing

Run syntax validation:
```bash
clarinet check
```

## License

MIT
