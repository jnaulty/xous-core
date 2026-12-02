Real Sui mainnet transactions (TransactionData BCS, base64) made through fluid.io,
fetched with GraphQL `transaction(digest){ transactionBcs }` on 2026-12-02.

| file | digest | what |
|---|---|---|
| open_deposit | HGUaQhkNCKE2skFRqYehWwDeWws3VLK7guSQXq2fjvgz | init_position + deposit 3347 sats hBTC, share position |
| borrow | 3UJ1b9X82ZnrUqum94XQhx34qE2Y357KxEojqka1pNyS | borrow 2 USDC (with position key) |
| deposit | GPv9NpvFF42czZSUWSQe9EUntCqh2gFC6u52appzhSve | add hBTC collateral from the address balance |
| withdraw | 8Mpq8ETsSbi73Xs8KoSS4WXskhhBiorJoLts7uXKgWhP | withdraw 40000 sats hBTC |
| repay_all | 43kSujU7s3JkUPyZGNHWgJ3wgyfEXGB8zH6q9BYMK9B6 | repay all USDC debt (debt = max) |
| close | 4jCZFuKsnrXG7MTD2ChweH3Ckxzt1eq3HWjL7p7BZ9d1 | withdraw all collateral, close position |
| lend_deposit | B6LGouYHADZzdT57m95vdDKZEwDzaYQZ5KtBjVE5cDse | lend 85155 USDC for fUSDC |
| lend_redeem | EGLg7SFk2g9UeUpTX9bmDgTkpSAwR4RKSFGEWbEzPds1 | redeem fUSDC from the address balance |
| lend_withdraw | DdhGA8oZzWqw9vy7wEkpAxQqiDjFeEsgYJXdPofnPvwZ | withdraw an exact USDC amount |
