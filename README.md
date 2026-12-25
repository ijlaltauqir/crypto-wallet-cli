# crypto-wallet-cli

A small wallet in one Python file. It makes a secp256k1 key pair (the kind Bitcoin and
Ethereum use), turns the public key into an address, and signs messages that anyone can
check. The private key is saved in a file that is encrypted with your passphrase.

**For learning, not real funds.** The addresses start with `learn`, so real wallets do not
accept them and nobody can send real money to one by mistake.

Project 5 of 10 in my beginner blockchain series.
Previous project: [merkle-tree-verifier](https://github.com/ijlaltauqir/merkle-tree-verifier).

## Try it

You need Python 3.10 or newer and one package, [cryptography](https://cryptography.io).

```
git clone https://github.com/ijlaltauqir/crypto-wallet-cli
cd crypto-wallet-cli
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python crypto_wallet_cli.py create ali.json
```

On Windows, use `.venv\Scripts\activate` instead of the `source` line.

| Command | What it does |
|---|---|
| `create WALLET` | makes a new key pair and saves it, encrypted with a passphrase |
| `show WALLET` | prints the address and the public key |
| `sign WALLET TEXT SIGNED` | signs a message and saves it in a new file |
| `verify SIGNED ADDRESS` | checks that this address signed the message |
| `tamper SIGNED TEXT NEW_FILE` | makes a changed copy on purpose, so you can test `verify` |

`verify` exits with 0 for a valid message, 1 for a rejected one, and 2 if it could not be
checked. No command ever overwrites a file.

You can share your address and the signed messages. Never share the wallet file or the
passphrase.

## Real output

Your keys and addresses will be different. The passphrase does not show while you type.

Ali makes a wallet and signs a message:

```
$ python crypto_wallet_cli.py create ali.json
New passphrase: 
Same passphrase again: 
Created ali.json, its private key is encrypted
Address: learnec4ba42370df46a7405308a94b1aa5ed9ba1cb0530e66eed
$ python crypto_wallet_cli.py sign ali.json "Ali pays Sara 5" signed.json
Passphrase: 
Saved the signed message in signed.json
$ python crypto_wallet_cli.py verify signed.json learnec4ba42370df46a7405308a94b1aa5ed9ba1cb0530e66eed
VALID: this address signed "Ali pays Sara 5"
```

Someone changes the message:

```
$ python crypto_wallet_cli.py tamper signed.json "Ali pays Sara 500" changed.json
Saved a copy with a different message in changed.json. Now run verify.
$ python crypto_wallet_cli.py verify changed.json learnec4ba42370df46a7405308a94b1aa5ed9ba1cb0530e66eed
REJECTED: the signature does not match the message
```

Sara signs the bigger payment with her own wallet and says it came from Ali. Her signature
is real, but the key does not belong to Ali's address:

```
$ python crypto_wallet_cli.py sign sara.json "Ali pays Sara 500" forged.json
Passphrase: 
Saved the signed message in forged.json
$ python crypto_wallet_cli.py verify forged.json learnec4ba42370df46a7405308a94b1aa5ed9ba1cb0530e66eed
REJECTED: it was signed with a key that does not belong to this address
```

She steals the wallet file, but she does not know the passphrase:

```
$ python crypto_wallet_cli.py sign ali.json "Ali pays Sara 500" stolen.json
Passphrase: 
error: wrong passphrase, or the wallet file was changed
```

## How it works

1. **Key pair.** The private key is a random number. The public key is a point on the
   secp256k1 curve, calculated from that number. Going from private to public is easy.
   Nobody knows a practical way to go back.
2. **Address.** It is the first 20 bytes of the SHA-256 hash of the public key, plus a 4
   byte checksum. If you type one character wrong, the checksum does not fit and you get
   an error.
3. **Signature.** It is made with ECDSA from the private key and the message. Anyone can
   check it with the public key, but only the private key can make it.
4. **Verify.** It checks two things: that the public key in the file gives the address you
   typed, and that the signature fits the message. The first one matters because anyone
   can make a valid signature with a key of their own.
5. **Encrypted file.** scrypt turns the passphrase into an encryption key. It needs about
   128 MB of memory for each guess, which makes guessing slow and expensive. AES-256-GCM
   then encrypts the private key, and also notices any change to the file.

### Two small details that matter

**The message prefix.** The program signs `crypto-wallet-cli message v1` together with your
text. Without it, someone could ask you to sign a harmless looking text that is really a
payment in another program. It is the same idea as the leaf and node prefixes in
`merkle-tree-verifier`: things with different meanings must never look the same.

**One form for each signature.** An ECDSA signature is two numbers, `r` and `s`. If `(r, s)`
is valid, then `(r, order - s)` is valid too, and anyone can calculate it without the
private key. This wallet only accepts the smaller `s`. Bitcoin and Ethereum wallets follow
the same rule, because a second form of the same signature once caused trouble for programs
that used it to recognise a payment.

## Run the tests

```
python -m unittest
```

27 tests. They cover published keys, changed messages, forged and copied signatures, every
single-character typing mistake in an address, wrong passphrases, changed wallet files,
and damaged files. One test uses the real scrypt setting, so the run takes about a second.

## Can you explain it?

1. Why does `verify` need the address, when the public key is already in the file?
2. Why is the passphrase not used directly as the encryption key?
3. Someone has your address and ten messages you signed. Can they sign an eleventh?

## Limits

- Do not use it for real money. Nobody has reviewed it, and it does not connect to any
  blockchain.
- If you forget the passphrase or lose the file, the key is gone. Real wallets give you a
  list of recovery words for this.
- Encryption only protects the stored file. A program that watches your keyboard can still
  steal the passphrase, and Python cannot reliably wipe the key from memory after use.
- `show` does not ask for the passphrase, so it trusts the file. If someone swaps the public
  key inside, `show` prints the wrong address. `sign` notices the change.
- A signature does not say when or how often a message counts. If "Ali pays Sara 5" is a
  payment, Sara could hand it in twice. Project 6, a transaction ledger, solves this.

Written with Claude as a coding partner.
