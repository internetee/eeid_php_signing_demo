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
function eeid_create_signing(array $cfg, string $filename, string $mime, string $bytes, bool $hashOnly, string $purpose, bool $autoReturn = false): array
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
    // Opt-in: after a successful signing eeID sends the signer back to redirect_uri on its own
    // after a few seconds, instead of waiting for them to press "Back to the service".
    if ($autoReturn) {
        $body['auto_return'] = true;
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
function eeid_countersign_signing(array $cfg, string $container, string $purpose, bool $autoReturn = false): array
{
    return eeid_call('POST', '/api/signing/sessions', [
        'container'    => base64_encode($container),
        'purpose'      => $purpose !== '' ? $purpose : 'Adding a signature',
        'redirect_uri' => $cfg['returnUrl'],
    ] + ($cfg['postbackUrl'] !== '' ? ['postback_url' => $cfg['postbackUrl']] : [])
      + ($autoReturn ? ['auto_return' => true] : []), $cfg);
}

/**
 * A new signer session for a signing eeID already holds.
 *
 * No documents and no container: naming the signing is enough, because eeID kept them. This
 * is what to use when a round ended without a signature -- re-uploading the same bytes would
 * make a second signing record of the same document and a second thing to reconcile.
 *
 * Not the same as the signer's own "Try signing again", which reuses their live session. This
 * works after that session has expired, and starts a fresh round.
 */
function eeid_resume_signing(array $cfg, string $uuid, string $purpose): array
{
    return eeid_call('POST', '/api/signing/sessions', [
        'signing_uuid' => $uuid,
        'purpose'      => $purpose !== '' ? $purpose : 'Signing again',
        'redirect_uri' => $cfg['returnUrl'],
    ] + ($cfg['postbackUrl'] !== '' ? ['postback_url' => $cfg['postbackUrl']] : []), $cfg);
}

function eeid_signing_status(array $cfg, string $uuid): array
{
    return eeid_call('GET', '/api/signing/sessions/' . rawurlencode($uuid), null, $cfg);
}

/**
 * Purge: the documents and the signed container go, who signed stays.
 *
 * This is you finishing with a document, not somebody asking to be forgotten. It is what
 * DELETE does when you name nobody -- and it is deliberately not an erasure, so the signer's
 * name and identity code remain on the record afterwards.
 */
function eeid_purge_signing(array $cfg, string $uuid): array
{
    return eeid_call('DELETE', '/api/signing/sessions/' . rawurlencode($uuid), null, $cfg);
}

/**
 * Erase: the signer goes too.
 *
 * For a data-subject request that reaches you. `signer_id_code` names one person, which is
 * what such a request actually asks for when several people signed; without it every signer
 * on the document is erased. Either way the content is purged as well, because the identity
 * code is inside the signature in the container.
 */
function eeid_erase_signing(array $cfg, string $uuid, string $signerIdCode = ''): array
{
    $query = $signerIdCode !== ''
        ? '?signer_id_code=' . rawurlencode($signerIdCode)
        : '?erase_signers=true';

    return eeid_call('DELETE', '/api/signing/sessions/' . rawurlencode($uuid) . $query, null, $cfg);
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
        $autoReturn = isset($_POST['auto_return']);

        // Uploading an already signed container is what somebody does when they mean to add a
        // signature to it, so that is what happens -- rather than eeID refusing it as a
        // document and naming an API parameter this form cannot set.
        //
        // It is also the only way to reach countersigning of a container eeID did not produce:
        // the card's button can only offer containers eeID already holds, and an ASiC-E from
        // somewhere else is a signable thing too.
        // An upload that is already signed is a countersignature, whichever form it arrived
        // through: eeID matches it to the document it belongs to by container hash. Recorded
        // here so the page can say so, because otherwise this looks like create doing nothing
        // -- eeID answers with the *existing* signing_uuid, remember_signing() updates that
        // card in place, and no new card appears.
        $wasSignedUpload = looks_like_signed_container($bytes);
        $knownUuids = array_column(remembered_signings(), 'uuid');

        if ($wasSignedUpload) {
            [$status, $json, $raw, $curlError] =
                eeid_countersign_signing($cfg, $bytes, (string) ($_POST['purpose'] ?? ''), $autoReturn);
        } else {
            [$status, $json, $raw, $curlError] = eeid_create_signing(
                $cfg, $filename, $mime, $bytes, $hashOnly, (string) ($_POST['purpose'] ?? ''), $autoReturn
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
            // Whether this was a new document or a round on one that already existed is not
            // something the uploader can see otherwise: the card is the same card.
            $isNewDocument = !$knownUuids || !in_array($json['signing_uuid'], $knownUuids, true);
            header('Location: /' . ($wasSignedUpload
                ? '?notice=' . ($isNewDocument ? 'countersigned-new' : 'countersigned')
                    . '&uuid=' . urlencode((string) $json['signing_uuid'])
                : ''));
            exit;
        } else {
            $error = 'eeID refused the signing (HTTP ' . $status . '): ' . h((string) ($json['error'] ?? $raw));
        }
    }
}

if ($action === 'resume' && ($_SERVER['REQUEST_METHOD'] ?? '') === 'POST') {
    $uuid = (string) ($_POST['uuid'] ?? '');

    [$status, $json, $raw, $curlError] = eeid_resume_signing($cfg, $uuid, (string) ($_POST['purpose'] ?? ''));

    if ($curlError !== '') {
        $error = 'Could not reach eeID: ' . $curlError;
    } elseif ($status === 201 && isset($json['signing_uuid'])) {
        // The same signing_uuid, so remember_signing() updates this card in place rather than
        // adding another -- which is the point: one document, one card, a new round on it.
        remember_signing([
            'uuid'        => $json['signing_uuid'],
            'sign_url'    => public_sign_url($json['sign_url'] ?? '', $internalUrl, $publicUrl),
            'ingest_mode' => $json['ingest_mode'] ?? '',
            'created_at'  => date('c'),
            'expires_at'  => time() + (int) ($json['expires_in'] ?? 0),
        ]);
        header('Location: /');
        exit;
    } else {
        $error = 'eeID refused a new signing session (HTTP ' . $status . '): '
            . h((string) ($json['error'] ?? $raw));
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

if ($action === 'purge' && isset($_POST['uuid'])) {
    [$status, $json] = eeid_purge_signing($cfg, (string) $_POST['uuid']);
    $notice = $status === 200
        ? 'Purged. The documents and the container are gone. Who signed is still on the record — '
          . 'this is not an erasure, and does not answer one. Use Erase signers for that.'
        : 'Purge failed (HTTP ' . $status . '): ' . (string) ($json['error'] ?? '');
}

if ($action === 'erase' && isset($_POST['uuid'])) {
    [$status, $json] = eeid_erase_signing($cfg, (string) $_POST['uuid']);
    $notice = $status === 200
        ? 'Erased. The signers\' names and identity codes are gone, the container is gone, and the record that a signing happened remains.'
        : 'Erase failed (HTTP ' . $status . '): ' . (string) ($json['error'] ?? '');
}

// The create form silently became a countersignature. Said plainly, because "nothing
// happened" is what it looks like from the outside.
if (isset($_GET['notice']) && str_starts_with((string) $_GET['notice'], 'countersigned')) {
    $uuid = h((string) ($_GET['uuid'] ?? '?'));
    $notice = $_GET['notice'] === 'countersigned'
        ? 'That file is already signed, so eeID added a signature round to the document it '
            . 'belongs to (signing ' . $uuid . ') instead of creating a new signing. Its card '
            . 'is below, with a signer waiting -- which is why no new card appeared. '
            . '"Add another signature" on the card does the same thing without the upload.'
        : 'That file is already signed, so eeID recorded it as signing ' . $uuid
            . ' and added a signature round to it rather than starting a new document.';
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

  <div class="row">
    <input type="checkbox" id="auto_return" name="auto_return" style="width:auto">
    <label for="auto_return" style="margin:0; font-weight: 400;">
      Auto return — after a successful signing eeID sends the signer back here by itself after a
      few seconds (<code>auto_return: true</code>), instead of waiting for "Back to the service".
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
  // Whether the content is gone, which is the question every "can this still be signed"
  // guard below is really asking. An erasure purges as well, so erased implies purged -- but
  // a purge on its own leaves the signers named, and keying those guards off `erased` alone
  // went on offering to sign a document eeID no longer holds.
  $purged = $erased || !empty($remote['purged_at']);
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
  // A purged document has nothing left to sign -- no documents, no container -- so no round
  // is waiting on it however its signatures read.
  $awaiting = !$purged && $state === 'pending';
  if (!$purged) {
    foreach ($remote['signatures'] ?? [] as $sig) {
      if (($sig['status'] ?? '') === 'pending') { $awaiting = true; break; }
    }
  }
  // A round that ended in failure can be tried again on the *same* link: nothing was signed,
  // so eeID keeps the document, the signer's confirmation of it and their place in the flow,
  // and the result page offers them "Try signing again". So the demo has to keep offering the
  // link too -- otherwise a signer whose card or network let them down looks, from here, like
  // a signing that is simply over.
  //
  // eeID answers this, because the status cannot. A cancellation is recorded as `failed` on
  // purpose -- an integrator needs the same thing from both, which is to stop waiting -- so
  // `failed` covers a round that broke *and* a signer who chose to stop, and only the first
  // can be tried again. Inferring it here offered "try again" on cancelled signings, and the
  // link then landed on "Signing cancelled" with nothing to click.
  //
  // It is also false once the signer's session has expired, which is the other reason a link
  // is not worth opening.
  $retryable = !$purged && !$awaiting
    && !empty($remote['signer_can_retry']) && !empty($s['sign_url']);

  // Only the waiting case is judged by the clock, and only because eeID offers no better
  // signal for it. `expires_at` is this demo's own guess, made once from `expires_in` at
  // creation: the session's life in Redis is refreshed every time it is written, so a signer
  // who got as far as failing a round has a link that outlives the guess. Applying it to the
  // retry case hid the button on exactly the signings eeID had just said were retryable --
  // and `signer_can_retry` already answers expiry, because an expired session is no session.
  $linkExpired = $awaiting && !empty($s['expires_at']) && time() >= $s['expires_at'];

  // Starting a fresh round on a document eeID already holds. This is the answer whenever a
  // round is over and nobody is waiting: the last one failed, or was cancelled, or its link
  // expired. No upload, and the same signing_uuid, so the card stays one card.
  //
  // The signer's own retry wins where it exists, because it keeps their live session and the
  // signature row already allocated to them rather than starting another round.
  // "No usable signer link right now", which includes a pending round whose link has run
  // out -- the case a bare !$awaiting test missed, and the one where a new round is most
  // obviously the answer.
  // eeID does not know this signing any more: erased outright, or belonging to other
  // credentials than the ones in .env. Either way there is nothing left to do with the card.
  // Assigned before $resumable reads it -- the other way round it was an undefined variable,
  // so the guard was always true and PHP warned on every card.
  $unknown = $s['status_http'] === 404;
  $resumable = !$purged && !$unknown && !$retryable
    && !($awaiting && !$linkExpired)
    && in_array($state, ['pending', 'failed'], true);
  $pill   = ($erased || $purged) ? '' : ($state === 'signed' ? 'signed' : ($state === 'failed' ? 'failed' : ''));
?>
  <div class="card">
    <div class="row" style="justify-content: space-between; margin-top: 0">
      <strong><?= h($s['filename']) ?></strong>
      <span class="pill <?= $pill ?>">
        <?php if ($unknown): ?>gone<?php elseif ($erased): ?>erased<?php elseif ($purged): ?>purged<?php elseif ($linkExpired): ?>link expired<?php else: ?><?= h($state) ?><?php endif; ?>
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
      <?php elseif ($resumable): ?>
        <?php /* eeID keeps the document, so this needs no upload: it names the signing and
                 gets a new session on the same record, which keeps one card per document.
                 Offered alongside the signer's own retry only when that is not available --
                 one call to action per card. */ ?>
        <form method="post" action="/?action=resume" style="display:inline">
          <input type="hidden" name="uuid" value="<?= h($s['uuid']) ?>">
          <input type="hidden" name="purpose" value="Signing <?= h((string) $s['filename']) ?> again">
          <button class="btn" type="submit">Start a new signing round</button>
        </form>
        <a class="btn secondary" href="/">Refresh</a>
      <?php elseif ($retryable): ?>
        <?php /* The same link, deliberately. It lands on eeID's result page, which explains
                 what went wrong and carries the "Try signing again" button -- so the signer
                 sees why the last attempt failed before starting another, rather than being
                 dropped back at the method chooser with no explanation. */ ?>
        <a class="btn" href="<?= h($s['sign_url']) ?>" target="_blank" rel="noopener">Open as the signer to try again →</a>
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
        <?php if (!$awaiting && !$retryable && !$resumable): ?>
          <form method="post" action="/?action=countersign" style="display:inline">
            <input type="hidden" name="uuid" value="<?= h($s['uuid']) ?>">
            <input type="hidden" name="purpose" value="Adding a signature to <?= h((string) $s['filename']) ?>">
            <button class="btn" type="submit">Add another signature</button>
          </form>
        <?php endif; ?>
      <?php endif; ?>

      <?php /* Two buttons because they answer two different people. Purge is you finishing
               with a document; Erase signers answers somebody exercising a right against you,
               and is the only one that removes a name. One button doing both meant a routine
               tidy-up was recorded as having erased whoever signed. */ ?>
      <?php if (!$unknown && !$purged && in_array($state, ['signed', 'failed'], true)): ?>
        <form method="post" action="/?action=purge" style="display:inline">
          <input type="hidden" name="uuid" value="<?= h($s['uuid']) ?>">
          <button class="btn secondary" type="submit">Purge</button>
        </form>
      <?php endif; ?>

      <?php if (!$unknown && !$erased && in_array($state, ['signed', 'failed'], true)): ?>
        <form method="post" action="/?action=erase" style="display:inline">
          <input type="hidden" name="uuid" value="<?= h($s['uuid']) ?>">
          <button class="btn secondary" type="submit">Erase signers</button>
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

    <?php if ($resumable && $state === 'failed'): ?>
      <p class="events">
        That round is over and the signer's link is spent — a cancellation and a round that
        broke both read <code>failed</code>, and <code>signer_can_retry</code> is false for
        this one. The document is still here though: <strong>Start a new signing round</strong>
        names the signing and gets a fresh link without re-uploading anything, so this stays
        one card for one document.
      </p>
    <?php endif; ?>

    <?php if ($retryable): ?>
      <p class="events">
        The last round failed and nothing was signed, so the signer's link still works. eeID
        keeps the document, their confirmation of it and their place in the flow: opening the
        link shows them why it failed and offers to try again, with the same signature rather
        than a new one. A <code>signing_failed</code> postback has already been sent — if the
        retry succeeds, <code>signing_completed</code> follows and supersedes it.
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
        Erased on <?= h((string) $remote['erased_at']) ?>. The signers' names and identity codes
        are gone, the documents and the container with them. What is left — the uuid, the
        status, when it was signed, the digests — names nobody, and is the evidence that this
        signature was produced correctly.
      </p>
    <?php elseif ($purged): ?>
      <p class="events warn">
        Purged on <?= h((string) $remote['purged_at']) ?>. The documents and the container are
        gone, so there is nothing left to sign or download — but <strong>this was not an
        erasure</strong>: who signed is still on the record, and the Signatures list above
        still names them. If somebody has asked you to forget them, <em>Erase signers</em> is
        the one that answers that.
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
