# pq-account

A test ERC-4337 account that verifies a hash-based one-time signature (WOTS+, RFC 8391) on chain, with a published test suite. Not audited, not for funds. The chain coverage table in the repository README says where it ran.

```
bash setup.sh        # pinned dependencies into lib/ (forge-std, account-abstraction v0.8.0, OpenZeppelin 5.1.0)
forge test           # 17 tests
```
