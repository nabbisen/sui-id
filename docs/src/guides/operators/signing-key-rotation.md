# Signing key rotation

sui-id signs every token with one Ed25519 key. Applications fetch the public half
from `/.well-known/jwks.json`. You see the keys under *Security → Signing keys*:

| State | Meaning |
|---|---|
| **Signing** | This key signs new tokens |
| **Publishing** | A new key, less than five minutes old. Applications can already fetch it; it does not sign yet |
| **Retired** | An older key. It signs nothing, but stays published so that its tokens can still be checked |

## Rotate

Choose **Rotate signing key**. A new key is made and published. The old one goes on signing
for five minutes, and then the new one takes over by itself. Nobody has to sign in again.

There is no schedule in sui-id. Once every three months is a reasonable habit.

## Delete a retired key

Wait until the last token it signed has expired: with the default settings,
15 minutes after it stopped signing. The page says until when its tokens may still be
valid. Deleting it earlier makes applications refuse those tokens.

Refresh tokens do not matter here: no signing key is involved in them.

## If something was stolen

Rotate the signing key **at once** if an administrator's account, the master key, or a
backup got into the wrong hands. Then:

1. After five minutes, when the new key signs, delete the old one without waiting any longer. Whoever has it can make tokens that
   your applications accept, for as long as it is published. Applications that keep a copy of the
   published keys go on accepting it until they fetch them again.
2. [Rotate the master key](master-key.md#rotating-the-master-key), if the key file or a backup was exposed.
3. Rotate the secret of every confidential app that was exposed.

New keys end no sign-in, and change no password. If a backup, the database or an administrator's
account was exposed, do this as well:

4. **End the sign-ins, administrators first.** [Disable](../dangerous-operations.md#people) each
   account and enable it again. That ends its sign-ins and its apps' refresh tokens. You cannot
   disable your own account. For that one, [change your password](self-service-security.md#changing-ones-own-password)
   and let it sign out your other sign-ins, then sign out and sign in again.
5. **Change the other passwords as well, administrators first.** A backup holds them only as hashes, but a weak one can be
   guessed from its hash. Give the others a [recovery link](../dangerous-operations.md#issuing-a-recovery-link).
6. **If the master key was exposed together with the database, as in a plain backup,** everything
   sealed under that key can be read. Set up every authenticator app again, change the
   [mail server](email.md)'s password there and in sui-id, and rotate the secrets of all confidential apps.
