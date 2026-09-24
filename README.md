# eeID signing demo

**Who this is for: most integrators.** eeID hosts the signer's page — it shows the document,
takes the confirmation, runs the signing method and hands you back the container. All you need
is the OAuth2 credentials you already have for authentication.

That includes the case where **eeID must never see your documents**: tick *hash-only* and you
send digests instead of files. You do not need the headless endpoints for confidentiality, and
you do not need a contract with SK.

A small PHP application that signs a document with eeID, end to end: upload a file, send the
signer to eeID, watch the postbacks arrive, download the signed ASiC-E container, and erase it
again.

One file, no Composer dependencies. It is meant to be read as much as run —
[`index.php`](index.php) is the whole integration, and the comments say *why* each call is
shaped the way it is.

```shell
git clone …/eeid_php_signing_demo.git
cd eeid_php_signing_demo
cp .env.example .env          # fill in EEID_CLIENT_ID and EEID_CLIENT_SECRET
docker compose up --build
```

Then open <http://localhost:8082>.

## Before it works

Signing is off by default on a service, and its return addresses are allowlisted. In the
[eeID Manager](https://eeid.ee), on your service's edit form:

1. tick **Enable signing**
2. under **Signing redirect URIs**, add `http://localhost:8082/?action=returned`
3. save

Without the first you get `403 Signing is not enabled for this client`; without the second,
`400 redirect_uri is not allowlisted for this service`. The list is compared exactly — a prefix
is not a match.

Your service also needs at least one signing-capable authentication method (Smart-ID, Mobile-ID
or the ID card), because the methods available for signing are taken from that list.

## What it demonstrates

**Creating a signing.** `POST /api/signing/sessions`, authenticated with HTTP Basic using the
OAuth2 client credentials your service already has. No token step. Back comes a `signing_uuid`
— your durable handle — and a `sign_url` for the signer.

**Two ingest modes.** Tick *hash-only* and the demo sends SHA-256 and SHA-512 instead of the
file. eeID never receives the document: the signing page shows the signer its name and digest
and tells them the document is with you. What comes back at the end is a **hashcode
container** — the signature and its manifests, with no documents in it — which you merge your
own bytes into: copy every entry, drop `META-INF/hashcodes-*.xml`, add the file, and keep the
`mimetype` entry first and stored. The mode is derived from what you send, not declared.

Which to pick: full-file unless you have a reason. Hash-only exists for documents you cannot
hand to a third party, and it moves work to you — showing the signer the document, and
assembling the final container — in exchange for eeID never holding the file.

**Postbacks, verified.** If `EEID_POSTBACK_URL` is set, eeID POSTs `signer_signed`,
`signing_completed` and `signing_failed` to it, each carrying an HMAC-SHA256 over
`"<X-EEID-Timestamp>.<raw body>"` keyed with your client secret. The demo verifies the
signature *and* the timestamp before recording anything — the endpoint is public, and an
unverified body is whatever the internet sent. Anything it fails to verify is answered `401`.

**Polling.** The page also asks `GET /api/signing/sessions/{uuid}` on every load, so it works
with postbacks switched off entirely. That endpoint answers from eeID's durable record, which
outlives the signer's session.

**Collecting the container.** `GET …/container` streams the ASiC-E. The demo shows the
`container_hash` so you can check the file you received is the file eeID produced.

**Erasing.** `DELETE /api/signing/sessions/{uuid}` removes everything that names a person —
including the container, because the identity code is inside the signature itself. The record
that a signing happened remains.

## The list of signings

The cards are this demo's own memory, kept in its PHP session — eeID has no notion of "the
signings I was looking at". A card can therefore outlive what it points at, and says which:

| Card | What it means |
| ---- | ------------- |
| `pending` | Waiting for the signer. The link works |
| `link expired` | The signer's session ran out. The link now answers "session not found", the same as an unknown token — eeID will not say which, so a link cannot be probed. Create a new signing |
| `signed` | Finished. Collect the container, or add another signature |
| `failed` | The round ended without a signature. Nothing was signed, so the signer's link still works: opening it shows them why and offers **Try signing again**, on the same signature rather than a new one. `signing_failed` has already been sent; if the retry succeeds, `signing_completed` follows and supersedes it. A countersigning round that fails leaves the document `signed` — an earlier signature still stands — and marks only that round |
| `purged` | You finished with the document: the files and the container are gone, so there is nothing left to sign or download. **Not an erasure** — who signed is still on the record |
| `erased` | Personal data removed on request; the record that a signing happened remains |
| `gone` | eeID does not know it: erased outright, or created with different credentials than this demo now has |

**Remove from list** drops a card from this demo's own list and nothing else. It is not
erasure — eeID keeps the signing either way.

**Purge** and **Erase signers** answer two different people, and `DELETE` asks which you mean.
Purge is you finishing with a document: the files and the container go, and who signed stays.
Erase signers answers somebody exercising a right against you, and is the only one that removes
a name — `signer_id_code` for one person, or every signer on the document without it.

Erasing takes the container with it, because the identity code is inside the signature the
container holds — *unless somebody else still signed it*. Then the container stays: it is the
other signers' only proof that they signed, and deleting it would answer one person's request by
destroying other people's records. Their code survives inside it, and `erasure.retained` says so
with the reason, because you are the one who has to tell them.

## Reading the flow

The interesting part is what the demo *doesn't* rely on.

The redirect back to `?action=returned` is a convenience for the signer, not a source of
truth. Close the tab on the signing page instead of coming back: the signature is still
produced, the postback still arrives, and the demo still shows the signing as completed on the
next refresh. That is deliberate — a signer may open `sign_url` on a phone while your session
is on their laptop, and then the redirect never reaches you at all.

The returned URL carries `signing_uuid` and `status`. It does not carry the signer's session
token, which is their capability for the signed document and has no business in your logs.

## Testing without a phone

In the `Test` environment, Smart-ID's demo accounts answer on their own. Identity code
`40504040001` (Estonia) completes both the certificate choice and the signature without a
device, which is what makes an automated run of this demo possible. The full list is at
[sk-eid.github.io/smart-id-documentation/test_accounts.html](https://sk-eid.github.io/smart-id-documentation/test_accounts.html).

Test signings are free and produce real containers signed with demo certificates: they validate
as test signatures and have no legal effect.

## Against a local eeID stack

If eeID runs in Docker on the same machine:

```shell
cp docker-compose.override.yml.example docker-compose.override.yml
```

That joins the eeID stack's Docker network, which does two things — this demo can call the
login server on its private address, and eeID can reach this demo's `/postback` the same way.
Then in `.env`:

```
EEID_LOGIN_PUBLIC_URL=http://localhost:3003          # as the signer's browser reaches it
EEID_LOGIN_INTERNAL_URL=http://login-server:3000     # as this container reaches it
EEID_POSTBACK_URL=http://eeid-signing-demo:8082/postback
```

eeID builds `sign_url` from its own configured public origin:

```yaml
# eeID-login config/customization.yml
signing:
  public_url: http://localhost:3003
```

Without that it falls back to the host that called the API — the internal address — and the
signer gets a link their browser cannot open. The demo puts the public origin back as a
fallback (`public_sign_url()` in `index.php`), so it works either way, but configuring eeID is
the right fix and saves every integrator the same workaround.

**eeID refuses a `postback_url` that is not a public address**, and a Docker network is not
one. For local testing, name the host in eeID's own configuration:

```yaml
# eeID-login config/customization.yml
signing:
  postback_allowed_hosts: ['eeid-signing-demo']
```

That escape hatch is deliberately explicit, so a production deployment cannot acquire it by
accident. Leave `EEID_POSTBACK_URL` unset and the demo polls instead, which needs no
configuration at all.

## The headless path

This demo covers the hosted path, which is what most integrators want: eeID hosts the
signer's page and all you need are eeID credentials.

The **headless path** — `POST …/prepare` and `POST …/sign` — is not covered here. It exists for
integrators who drive the signer's *device* themselves: you hand eeID the signer's certificate,
it returns the digest of the XAdES `SignedInfo` to be signed, and you hand back the signature
value. That is the only thing it buys, and with Smart-ID it costs you a relying-party contract
with SK — the very thing eeID otherwise spares you. With an ID card it costs you your own Web
eID integration instead.

The hosted page signs with Smart-ID, Mobile-ID and the ID card, so the headless path is not the
way to reach any particular method. What it buys is keeping the signer inside your own
interface.

See the [eeID documentation](https://internetee.github.io/eeID-DOC/) for the merge rules that
go with hash-only ingest either way.
