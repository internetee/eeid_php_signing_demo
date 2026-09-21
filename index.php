<?php

declare(strict_types=1);

/**
 * eeID signing demo — the whole loop in one file.
 *
 * Signing splits differently from authentication. There is no token step and no redirect
 * dance: your backend creates a signing with its client credentials, you send the signer to a
 * page eeID hosts, and you learn the outcome server-side.
 *
 *   SERVER-SIDE create: POST /api/signing/sessions with the document. Back comes a
 *   signing_uuid — your durable handle — and a sign_url carrying the signer's own session
 *   token.
 *
 *   THE SIGNER: follows sign_url. eeID shows them the document, takes an explicit
 *   confirmation, and runs their signing method. Your application is not involved.
 *
 *   SERVER-SIDE outcome: either eeID POSTs to your postback_url, or you ask
 *   GET /api/signing/sessions/{uuid}. The redirect back to your site is a convenience for the
 *   signer, never your source of truth: they may close the tab, or have opened the link on a
 *   phone while your session is on their laptop.
 *
 *   SERVER-SIDE collect: GET /api/signing/sessions/{uuid}/container, an ASiC-E you keep.
 *
 * What this demo deliberately does NOT show is the headless path (/prepare and /sign), which
 * is for integrators driving their own signing method. See the eeID documentation.
 */

session_start();

$clientId     = getenv('EEID_CLIENT_ID') ?: '';
$clientSecret = getenv('EEID_CLIENT_SECRET') ?: '';
$publicUrl    = rtrim(getenv('EEID_LOGIN_PUBLIC_URL') ?: '', '/');
$internalUrl  = rtrim(getenv('EEID_LOGIN_INTERNAL_URL') ?: '', '/') ?: $publicUrl;
$postbackUrl  = getenv('EEID_POSTBACK_URL') ?: '';
$verifyTls    = (getenv('EEID_VERIFY_TLS') ?: '1') === '1';

// Postbacks arrive from eeID with no cookie, so they cannot land in the PHP session. A file
// shared by every request is the simplest thing that works; a real integration writes them
// wherever the signing itself is recorded.
const POSTBACK_LOG = '/tmp/eeid-postbacks.jsonl';

// eeID's default signer-session lifetime, used only to age a record remembered before this
// demo started keeping `expires_in`. The real value always comes from the create response.
const DEFAULT_SESSION_TTL = 1800;

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

/** @return array{0:int,1:mixed,2:string,3:string} [status, decoded json, raw body, curl error] */
function eeid_http(string $url, array $opts, bool $verifyTls): array
{
    $ch = curl_init($url);
    curl_setopt_array($ch, $opts + [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 60, // finalising calls a timestamp authority and an OCSP responder
        CURLOPT_SSL_VERIFYPEER => $verifyTls,
        CURLOPT_SSL_VERIFYHOST => $verifyTls ? 2 : 0,
    ]);
    $raw    = curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $err    = curl_error($ch);
    curl_close($ch);

    $raw  = is_string($raw) ? $raw : '';
    $json = json_decode($raw, true);

    return [$status, $json, $raw, $err];
}

/**
 * Every signing call is authenticated the same way: HTTP Basic with the OAuth2 client
 * credentials the service already has. No bearer token, no expiry to manage.
 */
function eeid_call(string $method, string $path, ?array $body, array $cfg): array
{
    $opts = [
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_USERPWD       => $cfg['clientId'] . ':' . $cfg['clientSecret'],
        CURLOPT_HTTPHEADER    => ['Content-Type: application/json', 'Accept: application/json'],
    ];
    if ($body !== null) {
        $opts[CURLOPT_POSTFIELDS] = json_encode($body, JSON_UNESCAPED_SLASHES);
    }

    return eeid_http($cfg['internal'] . $path, $opts, $cfg['verifyTls']);
}

// ---------------------------------------------------------------------------
// The four calls this demo makes
// ---------------------------------------------------------------------------

/**
 * Creates the signing.
 *
 * `hashOnly` sends digests instead of bytes, and eeID never receives the document. The signing
 * page then shows its name and SHA-256 and tells the signer the document is with you. What
 * comes back at the end is a *hashcode* container — the signature and its manifests, with no
 * documents in it, because eeID never had them — which you merge your own bytes into. The mode
 * is derived from what you send, not declared, and a request mixing the two is refused.
 */
function eeid_create_signing(array $cfg, string $filename, string $mime, string $bytes, bool $hashOnly, string $purpose): array
{
    $document = ['filename' => $filename, 'mime_type' => $mime];

    if ($hashOnly) {
        // Base64 of the raw digest bytes, not hex.
        $document['sha256']    = base64_encode(hash('sha256', $bytes, true));
        $document['sha512']    = base64_encode(hash('sha512', $bytes, true));
        $document['byte_size'] = strlen($bytes);
    } else {
        $document['content'] = base64_encode($bytes);
    }

    $body = [
        'documents'      => [$document],
        // Shown on the signing page and, for Smart-ID, on the signer's own phone. The signer is
        // about to be legally bound; "eeID" on the screen would tell them nothing.
        'purpose'        => $purpose !== '' ? $purpose : 'Signing demo',
        // Must be registered on the service, and compared exactly.
        'redirect_uri'   => $cfg['returnUrl'],
    ];
    // No signing_method: which methods a service signs with is configured on the service in
    // eeID manager and chosen by the signer, exactly as for authentication. eeID refuses the
    // parameter outright rather than letting an integrator override that.
    if ($cfg['postbackUrl'] !== '') {
        $body['postback_url'] = $cfg['postbackUrl'];
    }

    return eeid_call('POST', '/api/signing/sessions', $body, $cfg);
}

/**
 * Add a signature to a container that already has one.
 *
 * `container` replaces `documents`. eeID takes the documents out of the container, keeps the
 * signatures already on it, and hands back a sign_url for the next signer exactly as create
 * does -- so from here the flow is identical: send the signer to the page, they pick a method
 * and sign, and the container comes back with one more signature.
 *
 * Do not send a signed container as a *document* instead. eeID refuses it now, and the reason
 * is worth knowing: signing it as a file nests the old container inside a new one whose only
 * visible signature is the new one, so it looks as though countersigning had replaced the
 * original rather than added to it.
 *
 * The rounds cannot overlap. Each one rewrites the container, so two signers starting from the
 * same container produce two containers with one new signature each, and those cannot be
 * combined. Wait for round N before starting round N+1.
 */
function eeid_countersign_signing(array $cfg, string $container, string $purpose): array
{
    return eeid_call('POST', '/api/signing/sessions', [
        'container'    => base64_encode($container),
        'purpose'      => $purpose !== '' ? $purpose : 'Adding a signature',
        'redirect_uri' => $cfg['returnUrl'],
    ] + ($cfg['postbackUrl'] !== '' ? ['postback_url' => $cfg['postbackUrl']] : []), $cfg);
}

function eeid_signing_status(array $cfg, string $uuid): array
{
    return eeid_call('GET', '/api/signing/sessions/' . rawurlencode($uuid), null, $cfg);
}

function eeid_erase_signing(array $cfg, string $uuid): array
{
    return eeid_call('DELETE', '/api/signing/sessions/' . rawurlencode($uuid), null, $cfg);
}

/** The container is not JSON — it is the ASiC-E itself. @return array{0:int,1:string} */
function eeid_container(array $cfg, string $uuid): array
{
    [$status, , $raw] = eeid_http(
        $cfg['internal'] . '/api/signing/sessions/' . rawurlencode($uuid) . '/container',
        [CURLOPT_USERPWD => $cfg['clientId'] . ':' . $cfg['clientSecret']],
        $cfg['verifyTls']
    );

    return [$status, $raw];
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function current_origin(): string
{
    $scheme = (($_SERVER['HTTPS'] ?? '') === 'on') ? 'https' : 'http';
    return $scheme . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost:8082');
}

/**
 * A belt-and-braces fallback, and normally a no-op.
 *
 * eeID builds sign_url from its own configured public origin (`signing.public_url`), so a
 * backend calling the login server on a private address still gets a URL the signer's browser
 * can open. Where that is not configured, eeID falls back to the host that called it — which
 * would be the private address — and this puts the public origin back.
 */
function public_sign_url(string $signUrl, string $internal, string $public): string
{
    if ($internal === $public || $signUrl === '') {
        return $signUrl;
    }

    $path = parse_url($signUrl, PHP_URL_PATH) ?: '';
    return $public . $path;
}

function remembered_signings(): array
{
    return array_map('normalise_signing', $_SESSION['signings'] ?? []);
}

/**
 * Fills in what an older remembered record is missing.
 *
 * This demo keeps its list in the PHP session, so records outlive any change to what is
 * stored about them — a card remembered before `expires_at` existed would otherwise never be
 * treated as expired, and would go on offering a link that cannot work. Deriving it from
 * `created_at` is a guess at eeID's default rather than a fact, which is exactly why the real
 * value is taken from `expires_in` when it is there.
 */
function normalise_signing(array $signing): array
{
    if (empty($signing['expires_at']) && !empty($signing['created_at'])) {
        $created = strtotime((string) $signing['created_at']);
        if ($created !== false) {
            $signing['expires_at'] = $created + DEFAULT_SESSION_TTL;
        }
    }

    return $signing;
}

function forget_signing(string $uuid): void
{
    $_SESSION['signings'] = array_values(array_filter(
        $_SESSION['signings'] ?? [],
        static fn (array $signing): bool => ($signing['uuid'] ?? null) !== $uuid
    ));
}

/**
 * One card per document, not per round.
 *
 * A countersignature does not create a second signing: eeID recognises the container it is
 * given, attaches the new signature to the document it is already on, and answers with the
 * *same* signing_uuid and a fresh sign_url. Prepending blindly therefore produced two cards
 * for one document -- identical uuid, identical status, and "Remove from list" taking both,
 * because forget_signing() matches on the uuid.
 *
 * So a repeat uuid updates the card in place and counts a round. What changes between rounds
 * is the sign_url, which is the only thing that identifies one.
 */
function remember_signing(array $signing): void
{
    $signings = remembered_signings();

    foreach ($signings as $i => $existing) {
        if (($existing['uuid'] ?? null) !== $signing['uuid']) {
            continue;
        }

        $signing['round'] = (int) ($existing['round'] ?? 1) + 1;
        // The card names the document, not the file just uploaded: a container re-uploaded to
        // countersign it arrives called signed.asice, which is not what the document is.
        $signing['filename'] = $existing['filename'] ?? $signing['filename'];
        // Keep what the earlier round produced: eeID serves the container per document, so
        // the file on disk is the document's rather than any one round's.
        $signing['asice_path'] = $signing['asice_path'] ?? ($existing['asice_path'] ?? null);
        $signing['log'] = array_merge($existing['log'] ?? [], $signing['log'] ?? []);
        $signings[$i] = $signing;
        $_SESSION['signings'] = $signings;

        return;
    }

    array_unshift($signings, $signing);
    $_SESSION['signings'] = array_slice($signings, 0, 10);
}

function postbacks_for(string $uuid): array
{
    if (!is_readable(POSTBACK_LOG)) {
        return [];
    }

    $events = [];
    foreach (file(POSTBACK_LOG, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
        $event = json_decode($line, true);
        if (is_array($event) && ($event['signing_uuid'] ?? null) === $uuid) {
            $events[] = $event;
        }
    }

    return $events;
}

/**
 * Does this upload look like a container that has already been signed?
 *
 * Read from the raw bytes rather than parsed: entry names sit in a zip as plain text, so the
 * two things that matter are visible without unpacking it -- and this image has no zip
 * extension. Crude, and it does not need to be better, because eeID makes the real decision
 * either way. A file routed to `container` wrongly is refused for having no signature to
 * extend; one missed here is refused as a document. The heuristic can pick the wrong endpoint,
 * never the wrong outcome.
 */
function looks_like_signed_container(string $bytes): bool
{
    if (strncmp($bytes, "PK\x03\x04", 4) !== 0) {
        return false;
    }

    return str_contains($bytes, 'META-INF/signatures')
        && (str_contains($bytes, 'application/vnd.etsi.asic-e+zip')
            || str_contains($bytes, 'application/vnd.etsi.asic-s+zip'));
}

function h(?string $value): string
{
    return htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8');
}

$cfg = [
    'clientId'     => $clientId,
    'clientSecret' => $clientSecret,
    'internal'     => $internalUrl,
    'public'       => $publicUrl,
    'postbackUrl'  => $postbackUrl,
    'verifyTls'    => $verifyTls,
    'returnUrl'    => current_origin() . '/?action=returned',
];

// ---------------------------------------------------------------------------
// Receiving a postback
// ---------------------------------------------------------------------------
//
// This endpoint is public and unauthenticated — anything on the internet can POST to it, and
// a service that acted on "signing_completed" would be acting on whatever arrived. The
// signature is what makes the message eeID's.

if (($_SERVER['REQUEST_URI'] ?? '') === '/postback' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $raw       = file_get_contents('php://input') ?: '';
    $timestamp = $_SERVER['HTTP_X_EEID_TIMESTAMP'] ?? '';
    $received  = $_SERVER['HTTP_X_EEID_SIGNATURE'] ?? '';

    // HMAC over "<timestamp>.<raw body>" — the raw body, exactly as received, not a re-encoded
    // version of the parsed JSON. The timestamp is inside what is signed so that a delivery
    // captured today cannot be replayed tomorrow.
    $expected = 'sha256=' . hash_hmac('sha256', $timestamp . '.' . $raw, $clientSecret);

    if (!hash_equals($expected, $received)) {
        http_response_code(401);
        exit("signature mismatch\n");
    }

    // A timestamp far from our own clock means a replay of something old, whatever its
    // signature says.
    if (abs(time() - (int) $timestamp) > 300) {
        http_response_code(401);
        exit("stale timestamp\n");
    }

    $event = json_decode($raw, true);
    if (is_array($event)) {
        $event['received_at'] = date('c');
        file_put_contents(POSTBACK_LOG, json_encode($event) . "\n", FILE_APPEND | LOCK_EX);
    }

    // Anything other than 2xx is retried with backoff, so handling has to be idempotent.
    http_response_code(200);
    exit("ok\n");
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

$action  = $_GET['action'] ?? '';
$error   = null;
$notice  = null;

if ($action === 'create' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $upload = $_FILES['document'] ?? null;

    if (!$upload || ($upload['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
        $error = 'Choose a document to sign.';
    } elseif ($clientId === '' || $clientSecret === '') {
        $error = 'EEID_CLIENT_ID / EEID_CLIENT_SECRET are not set. Copy .env.example to .env and fill them in.';
    } else {
        $bytes = file_get_contents($upload['tmp_name']) ?: '';
        // A filename is a filename, not a path: eeID refuses separators and traversal, because
        // the name becomes an entry inside the signed container.
        $filename = basename((string) $upload['name']);
        $mime     = $upload['type'] ?: 'application/octet-stream';
        $hashOnly = isset($_POST['hash_only']);

        // Uploading an already signed container is what somebody does when they mean to add a
        // signature to it, so that is what happens -- rather than eeID refusing it as a
        // document and naming an API parameter this form cannot set.
        //
        // It is also the only way to reach countersigning of a container eeID did not produce:
        // the card's button can only offer containers eeID already holds, and an ASiC-E from
        // somewhere else is a signable thing too.
        if (looks_like_signed_container($bytes)) {
            [$status, $json, $raw, $curlError] =
                eeid_countersign_signing($cfg, $bytes, (string) ($_POST['purpose'] ?? ''));
        } else {
            [$status, $json, $raw, $curlError] = eeid_create_signing(
                $cfg, $filename, $mime, $bytes, $hashOnly, (string) ($_POST['purpose'] ?? '')
            );
        }

        if ($curlError !== '') {
            $error = 'Could not reach eeID: ' . $curlError;
        } elseif ($status === 201 && isset($json['signing_uuid'])) {
            remember_signing([
                'uuid'        => $json['signing_uuid'],
                'sign_url'    => public_sign_url($json['sign_url'] ?? '', $internalUrl, $publicUrl),
                'filename'    => $filename,
                'ingest_mode' => $json['ingest_mode'] ?? '',
                'created_at'  => date('c'),
                // The signer's session is held in Redis and expires; after that the link 404s
                // like any unknown token, because eeID will not tell a caller which of the two
                // it was. `expires_in` comes back from create precisely so you can know.
                'expires_at'  => time() + (int) ($json['expires_in'] ?? 0),
                // Kept only so the demo can show what a hash-only integrator would merge into.
                'sha256_hex'  => hash('sha256', $bytes),
            ]);
            header('Location: /');
            exit;
        } else {
            $error = 'eeID refused the signing (HTTP ' . $status . '): ' . h((string) ($json['error'] ?? $raw));
        }
    }
}

if ($action === 'countersign' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $sourceUuid = (string) ($_POST['uuid'] ?? '');

    // The container comes from eeID rather than from this demo's disk: it is the authoritative
    // copy, and fetching it is also the check that there is something to countersign.
    [$httpStatus, $container] = eeid_container($cfg, $sourceUuid);

    if ($httpStatus !== 200 || $container === '') {
        $error = 'No container to add a signature to yet (HTTP ' . $httpStatus . ').';
    } else {
        $source = null;
        foreach (remembered_signings() as $remembered) {
            if ($remembered['uuid'] === $sourceUuid) { $source = $remembered; break; }
        }

        [$status, $json, $raw, $curlError] = eeid_countersign_signing(
            $cfg, $container, (string) ($_POST['purpose'] ?? '')
        );

        if ($curlError !== '') {
            $error = 'Could not reach eeID: ' . $curlError;
        } elseif ($status === 201 && isset($json['signing_uuid'])) {
            // Same signing_uuid as the source, because eeID attached the new signature to the
            // document rather than starting another one. remember_signing() recognises that
            // and updates the card in place.
            remember_signing([
                'uuid'        => $json['signing_uuid'],
                'sign_url'    => public_sign_url($json['sign_url'] ?? '', $internalUrl, $publicUrl),
                'filename'    => (string) ($source['filename'] ?? 'container'),
                'ingest_mode' => $json['ingest_mode'] ?? '',
                'created_at'  => date('c'),
                'expires_at'  => time() + (int) ($json['expires_in'] ?? 0),
            ]);
            header('Location: /');
            exit;
        } else {
            $error = 'eeID refused the countersignature (HTTP ' . $status . '): '
                . h((string) ($json['error'] ?? $raw));
        }
    }
}

if ($action === 'download' && isset($_GET['uuid'])) {
    [$status, $body] = eeid_container($cfg, (string) $_GET['uuid']);

    if ($status === 200 && $body !== '') {
        header('Content-Type: application/vnd.etsi.asic-e+zip');
        header('Content-Disposition: attachment; filename="signed.asice"');
        echo $body;
        exit;
    }

    $error = 'No container to download yet (HTTP ' . $status . ').';
}

if ($action === 'forget' && isset($_POST['uuid'])) {
    // Only this demo's list. eeID keeps the signing; this is how you stop looking at a card
    // whose signing is over. Erase, further down, is the one that removes anything.
    forget_signing((string) $_POST['uuid']);
    header('Location: /');
    exit;
}

if ($action === 'erase' && isset($_POST['uuid'])) {
    [$status, $json] = eeid_erase_signing($cfg, (string) $_POST['uuid']);
    $notice = $status === 200
        ? 'Erased. The signer\'s name and identity code are gone, the container is gone, and the record that a signing happened remains.'
        : 'Erase failed (HTTP ' . $status . '): ' . (string) ($json['error'] ?? '');
}

if ($action === 'returned') {
    // What eeID appends to the redirect: the signing's durable id and the outcome. Never the
    // signer's session token, which is their capability for the signed document.
    $notice = 'The signer came back: signing ' . h((string) ($_GET['signing_uuid'] ?? '?'))
        . ' is ' . h((string) ($_GET['status'] ?? '?')) . '.';
}

// Fresh status for everything we have created, so the page is never guessing.
$signings = [];
foreach (remembered_signings() as $signing) {
    [$status, $json] = eeid_signing_status($cfg, $signing['uuid']);
    $signing['status_http'] = $status;
    $signing['remote']      = is_array($json) ? $json : [];
    $signing['postbacks']   = postbacks_for($signing['uuid']);
    $signings[] = $signing;
}

$configured = $clientId !== '' && $clientSecret !== '' && $publicUrl !== '';

?><!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>eeID signing demo</title>
<style>
  :root { color-scheme: light dark; }
  /* Without this, a width:100% input adds its own padding and border on top of the 100% and
     overhangs the card's right padding -- the field looks misaligned with everything above
     it, which is exactly what it is. */
  *, *::before, *::after { box-sizing: border-box; }
  body { font: 15px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
         max-width: 860px; margin: 0 auto; padding: 2rem 1.25rem 4rem; }
  h1 { font-size: 1.5rem; margin-bottom: .25rem; }
  h2 { font-size: 1.05rem; margin-top: 2rem; }
  .sub { opacity: .7; margin-top: 0; }
  form.card, .card { border: 1px solid #8884; border-radius: 10px; padding: 1rem 1.15rem; margin: 1rem 0; }
  label { display: block; margin: .75rem 0 .25rem; font-weight: 600; font-size: .9rem; }
  input[type=text], input[type=file] { width: 100%; padding: .5rem; border: 1px solid #8886;
         border-radius: 6px; background: transparent; color: inherit; font: inherit; }
  .row { display: flex; gap: .5rem; align-items: center; margin-top: .75rem; }
  button, .btn { font: inherit; padding: .5rem .9rem; border-radius: 6px; border: 1px solid transparent;
         background: #2563eb; color: #fff; cursor: pointer; text-decoration: none; display: inline-block; }
  .btn.secondary { background: transparent; border-color: #8886; color: inherit; }
  .msg { padding: .7rem .9rem; border-radius: 8px; margin: 1rem 0; }
  .msg.error { background: #fee2e2; color: #7f1d1d; }
  .msg.notice { background: #dbeafe; color: #1e3a5f; }
  code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: .85em; }
  .pill { display: inline-block; padding: .1rem .5rem; border-radius: 999px; font-size: .78rem;
          border: 1px solid #8886; }
  .pill.signed { background: #dcfce7; color: #14532d; border-color: #86efac; }
  .pill.failed { background: #fee2e2; color: #7f1d1d; border-color: #fca5a5; }
  dl { display: grid; grid-template-columns: max-content 1fr; gap: .2rem .9rem; margin: .6rem 0 0; }
  dt { opacity: .65; font-size: .85rem; }
  dd { margin: 0; font-size: .85rem; word-break: break-all; }
  .events { margin-top: .6rem; font-size: .82rem; opacity: .85; }
  .warn { border-left: 3px solid #f59e0b; padding-left: .75rem; }
</style>
</head>
<body>

<h1>eeID signing demo</h1>
<p class="sub">Create a signing, send the signer to eeID, collect the signed container.</p>

<?php if (!$configured): ?>
  <div class="msg error">
    Not configured. Copy <code>.env.example</code> to <code>.env</code> and set
    <code>EEID_CLIENT_ID</code>, <code>EEID_CLIENT_SECRET</code> and
    <code>EEID_LOGIN_PUBLIC_URL</code>.
  </div>
<?php endif; ?>

<?php if ($error): ?><div class="msg error"><?= $error ?></div><?php endif; ?>
<?php if ($notice): ?><div class="msg notice"><?= $notice ?></div><?php endif; ?>

<form class="card" method="post" action="/?action=create" enctype="multipart/form-data">
  <label for="document">Document</label>
  <input type="file" id="document" name="document" required>

  <label for="purpose">Purpose — shown to the signer, and on their phone</label>
  <input type="text" id="purpose" name="purpose" value="Signing demo" maxlength="150">

  <div class="row">
    <input type="checkbox" id="hash_only" name="hash_only" style="width:auto">
    <label for="hash_only" style="margin:0; font-weight: 400;">
      Hash-only — send digests, never the file. eeID shows the signer a name and a SHA-256, and
      returns a hashcode container you merge your own bytes into.
    </label>
  </div>

  <p class="sub" style="margin:.75rem 0 0; font-size:.85rem">
    The signer picks the country and the method on eeID's page, from what your service is
    configured for in <a href="https://eeid.ee">eeID manager</a> — the same arrangement as
    authentication. There is no method parameter to send.
  </p>

  <div class="row">
    <button type="submit">Create signing</button>
    <span class="sub mono"><?= $postbackUrl !== '' ? 'postbacks on' : 'polling only' ?></span>
  </div>
</form>

<?php if (!$signings): ?>
  <p class="sub">Nothing yet. Create a signing above, then follow the link as the signer would.</p>
<?php endif; ?>

<?php foreach ($signings as $s):
  $remote = $s['remote'];
  $state  = (string) ($remote['status'] ?? 'unknown');
  $erased = !empty($remote['erased_at']);
  // A pending signing whose session has run out cannot be opened again — the document and
  // the signer's place in the flow lived there.
  // Whether a round is waiting for somebody. Two ways that can be true, and taking either
  // one alone breaks the other case:
  //
  //   * the document is still `pending` -- a first signature, which has no signature row at
  //     all yet, because eeID creates that row when the signature is finalised;
  //   * the document is `signed` and carries a pending signature -- a countersigning round
  //     allocated after an earlier signature was made. A document is signed once *anybody*
  //     has signed it, not once everybody has.
  //
  // Asking only the document hid a countersigning round; asking only the signatures hid a
  // first signature. Both were shipped, in that order.
  // An erased document has nothing left to sign -- no documents, no container -- so no round
  // is waiting on it however its signatures read.
  $awaiting = !$erased && $state === 'pending';
  if (!$erased) {
    foreach ($remote['signatures'] ?? [] as $sig) {
      if (($sig['status'] ?? '') === 'pending') { $awaiting = true; break; }
    }
  }
  $linkExpired = $awaiting && !empty($s['expires_at']) && time() >= $s['expires_at'];
  // eeID does not know this signing any more: erased outright, or belonging to other
  // credentials than the ones in .env. Either way there is nothing left to do with the card.
  $unknown = $s['status_http'] === 404;
  $pill   = $erased ? '' : ($state === 'signed' ? 'signed' : ($state === 'failed' ? 'failed' : ''));
?>
  <div class="card">
    <div class="row" style="justify-content: space-between; margin-top: 0">
      <strong><?= h($s['filename']) ?></strong>
      <span class="pill <?= $pill ?>">
        <?php if ($unknown): ?>gone<?php elseif ($erased): ?>erased<?php elseif ($linkExpired): ?>link expired<?php else: ?><?= h($state) ?><?php endif; ?>
      </span>
    </div>

    <dl>
      <dt>signing_uuid</dt><dd class="mono"><?= h($s['uuid']) ?></dd>
      <dt>ingest</dt><dd><?= h($s['ingest_mode']) ?></dd>
      <?php if (!empty($remote['signer'])): ?>
        <dt>signer</dt>
        <dd><?= h((string) ($remote['signer']['name'] ?? '')) ?>
            <?= h((string) ($remote['signer']['id_code'] ?? '')) ?></dd>
      <?php endif; ?>
      <?php if (!empty($remote['container_hash'])): ?>
        <dt>container SHA-256</dt><dd class="mono"><?= h((string) $remote['container_hash']) ?></dd>
      <?php endif; ?>
      <?php if (!empty($remote['signed_at'])): ?>
        <dt>signed at</dt><dd><?= h((string) $remote['signed_at']) ?></dd>
      <?php endif; ?>
      <?php /* Straight from eeID's status response, which reports every signature on the
               document since it started modelling them as rows. Better than counting rounds
               locally: this is what eeID actually holds, including a signature that is
               allocated and not yet made. */ ?>
      <?php if (!empty($remote['signatures'])): ?>
        <dt>signatures</dt>
        <dd>
          <?php foreach ($remote['signatures'] as $sig): ?>
            <div>
              #<?= (int) ($sig['sequence'] ?? 0) ?>
              <?= h((string) ($sig['status'] ?? '?')) ?>
              <?php if (!empty($sig['erased_at'])): ?>
                — erased
              <?php elseif (!empty($sig['signer_name'])): ?>
                — <?= h((string) $sig['signer_name']) ?>
              <?php endif; ?>
            </div>
          <?php endforeach; ?>
        </dd>
      <?php endif; ?>
    </dl>

    <div class="row">
      <?php if ($unknown): ?>
      <?php elseif ($awaiting && !$linkExpired): ?>
        <a class="btn" href="<?= h($s['sign_url']) ?>" target="_blank" rel="noopener">Open as the signer →</a>
        <a class="btn secondary" href="/">Refresh</a>
      <?php elseif ($linkExpired): ?>
        <a class="btn secondary" href="/">Refresh</a>
      <?php endif; ?>

      <?php if (!empty($remote['container_available'])): ?>
        <a class="btn" href="/?action=download&amp;uuid=<?= h($s['uuid']) ?>">Download the container</a>
        <?php /* Several signers on one document: the container goes back to eeID as
                 `container`, and the next signer gets their own sign_url. Do not re-upload the
                 downloaded .asice through the form above -- that signs it as a file and nests
                 it, which eeID now refuses outright.

                 Offered only while no round is waiting. Asking again with one outstanding
                 hands back the signature already allocated -- eeID reuses an unused one
                 rather than collecting phantom rows -- so the button would look like an
                 action and do nothing. And rounds cannot overlap in any case: each rewrites
                 the container, so eeID serialises them. One waiting signer at a time. */ ?>
        <?php if (!$awaiting): ?>
          <form method="post" action="/?action=countersign" style="display:inline">
            <input type="hidden" name="uuid" value="<?= h($s['uuid']) ?>">
            <input type="hidden" name="purpose" value="Adding a signature to <?= h((string) $s['filename']) ?>">
            <button class="btn" type="submit">Add another signature</button>
          </form>
        <?php endif; ?>
      <?php endif; ?>

      <?php if (!$unknown && !$erased && in_array($state, ['signed', 'failed'], true)): ?>
        <form method="post" action="/?action=erase" style="display:inline">
          <input type="hidden" name="uuid" value="<?= h($s['uuid']) ?>">
          <button class="btn secondary" type="submit">Erase</button>
        </form>
      <?php endif; ?>

      <form method="post" action="/?action=forget" style="display:inline">
        <input type="hidden" name="uuid" value="<?= h($s['uuid']) ?>">
        <button class="btn secondary" type="submit">Remove from list</button>
      </form>
    </div>

    <?php if ($awaiting && !$linkExpired): ?>
      <p class="events">
        A signature has been allocated on this document and nobody has made it yet. Open the
        link above as that signer. The document already reads <code>signed</code> because an
        earlier signature is on it — a document is signed once <em>anybody</em> has signed,
        not once everybody has.
      </p>
    <?php endif; ?>

    <?php if ($linkExpired): ?>
      <p class="events warn">
        The signer's link has expired — eeID holds their session for a limited time
        (<code>expires_in</code> from the create response) and this one has run out. Opening it
        now gives "session not found", which is also what an unknown token gives: eeID will not
        say which, so a link cannot be probed. Create a new signing to try again.
      </p>
    <?php endif; ?>

    <?php if ($erased): ?>
      <p class="events warn">
        Erased on <?= h((string) $remote['erased_at']) ?>. The signer's name and identity code
        are gone, the documents and the container with them. What is left — the uuid, the
        status, when it was signed, the digests — names nobody, and is the evidence that this
        signature was produced correctly.
      </p>
    <?php endif; ?>

    <?php if (!$erased && $state === 'signed' && ($s['ingest_mode'] ?? '') === 'hash_only'): ?>
      <p class="events warn">
        What downloads here is a <strong>hashcode container</strong>, not a finished document:
        eeID never had the file, so the container carries the signature and its manifests with
        nothing inside. Merge your own bytes into it — copy every entry, drop
        <code>META-INF/hashcodes-*.xml</code>, add the file, and keep the <code>mimetype</code>
        entry first and stored. Your file's SHA-256 was
        <span class="mono"><?= h($s['sha256_hex']) ?></span>.
      </p>
    <?php endif; ?>

    <?php if ($s['postbacks']): ?>
      <div class="events">
        <strong>Postbacks received</strong> (signature verified before being recorded):
        <ul>
          <?php foreach ($s['postbacks'] as $event): ?>
            <li><code><?= h((string) ($event['event'] ?? '')) ?></code>
                — status <?= h((string) ($event['status'] ?? '')) ?>,
                state <?= h((string) ($event['state'] ?? '')) ?>
                <?= !empty($event['error_code']) ? ', ' . h((string) $event['error_code']) : '' ?></li>
          <?php endforeach; ?>
        </ul>
      </div>
    <?php elseif ($postbackUrl !== ''): ?>
      <p class="events">No postbacks yet for this signing.</p>
    <?php endif; ?>

    <?php if ($unknown): ?>
      <p class="events warn">
        eeID does not know this signing any more — erased outright, or created with different
        credentials than the ones this demo is configured with. Nothing here can act on it;
        <strong>Remove from list</strong> drops it from this demo's own list, which is the
        only place it still exists.
      </p>
    <?php elseif ($s['status_http'] !== 200): ?>
      <p class="events warn">
        Status request returned HTTP <?= (int) $s['status_http'] ?>. eeID may be restarting —
        refresh in a moment.
      </p>
    <?php endif; ?>
  </div>
<?php endforeach; ?>

<h2>What to watch for</h2>
<ul class="sub" style="font-size: .9rem">
  <li>The signer is shown the document and must confirm it before anything reaches their phone.
      That confirmation is what makes the signature mean something.</li>
  <li>With Smart-ID the phone is asked <strong>twice</strong>: once for which account signs, then
      for PIN2 with the verification code shown on the page.</li>
  <li>Close the tab instead of coming back — the signature is still produced, and the postback
      still arrives. That is why the redirect is never the source of truth.</li>
  <li>The URL you were returned to carries <code>signing_uuid</code> and <code>status</code>, and
      not the signer's session token.</li>
</ul>

</body>
</html>
