"""Server-rendered browser interface. The Gateway owns sessions and file policy."""

import base64
from contextlib import asynccontextmanager
import hashlib
from html import escape
import os
import re
from urllib.parse import parse_qsl, quote

from fastapi import FastAPI, Request
import grpc
from python_multipart.exceptions import MultipartParseError
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser
from starlette.requests import ClientDisconnect
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response

from app.common import LIMIT, channel
import dcsm_pb2 as pb
import dcsm_pb2_grpc as rpc


PUBLIC_ORIGIN = os.getenv("PUBLIC_ORIGIN", "https://192.168.92.120")
GATEWAY_TARGET = os.getenv("GATEWAY_TARGET", "gateway:8443")
COOKIE = "__Host-dcsm_session"
COOKIE_OPTIONS = {"path": "/", "secure": True, "httponly": True, "samesite": "strict"}
SESSION_TOKEN = re.compile(r"[a-zA-Z0-9_-]{1,256}")
FORM_LIMIT = 8192
MULTIPART_OVERHEAD = 65536
RPC_TIMEOUT = 15
MUTATION_TIMEOUT = 25

CSS = """
:root {
  color-scheme: light; font: 100%/1.5 system-ui, sans-serif;
  --ink: #162b28; --muted: #465e57; --accent: #145846; --strong: #0c4536;
  --paper: #fbfcf9; --edge: #bdcec5; --wash: #eaf2ec; --danger: #963828;
  --limit: 70rem;
}
*, *::before, *::after { box-sizing: border-box; }
body { margin: 0; color: var(--ink); background: var(--paper); }
::selection { background: #c1e4d2; color: var(--ink); }
a { color: var(--accent); text-underline-offset: .2em; }
a:hover { color: var(--strong); }
:focus-visible { outline: 3px solid #945000; outline-offset: 3px; }
.skip { position: absolute; left: .75rem; top: .75rem; z-index: 1; background: white; padding: .75rem; }
.skip:not(:focus) { clip-path: inset(50%); }
header { background: var(--wash); border-top: .3rem solid var(--accent); border-bottom: 1px solid var(--edge); }
.wrap { width: min(var(--limit), 100% - 2rem); margin-inline: auto; }
.mast, .actions { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: .75rem 1rem; }
.mast { min-height: 4.25rem; padding-block: .5rem; }
.brand { font-weight: 750; letter-spacing: .03em; text-decoration: none; }
.actions { justify-content: flex-start; }
main { padding-block: 2.5rem 4rem; }
.narrow { max-width: 34rem; }
h1, h2, h3, p { margin: 0; overflow-wrap: anywhere; }
h1 { font-size: 2.25rem; line-height: 1.16; letter-spacing: -.035em; }
h2 { font-size: 1.3rem; line-height: 1.25; }
h3 { font-size: 1.05rem; }
h1 + p, h2 + p, p + p { margin-top: .55rem; }
.lead, .help { color: var(--muted); max-width: 65ch; }
.help { font-size: .9rem; }
.stack { display: grid; gap: 1rem; margin-top: 1.5rem; }
.workspace { display: grid; grid-template-columns: minmax(0, 1fr) minmax(15rem, 21rem); gap: 2rem 3rem; margin-top: 2.5rem; align-items: start; }
.upload { background: var(--wash); padding: 1.25rem; border-radius: .35rem; }
label { display: block; font-weight: 650; margin-bottom: .3rem; }
input, select, button, .button { font: inherit; }
input, select { width: 100%; min-width: 0; min-height: 2.75rem; border: 1px solid #6d867b; border-radius: .3rem; padding: .47rem .65rem; background: white; color: var(--ink); }
input[type=file] { font-size: .92rem; }
input + .help { margin-top: .3rem; }
button, .button { display: inline-flex; align-items: center; justify-content: center; min-height: 2.75rem; padding: .4rem .85rem; border: 1px solid transparent; border-radius: .3rem; text-decoration: none; font-weight: 650; color: white; background: var(--accent); cursor: pointer; }
button:hover, .button:hover { color: white; background: var(--strong); }
button.secondary, .button.secondary { background: transparent; border-color: #6d867b; color: var(--ink); }
button.secondary:hover, .button.secondary:hover { background: #dce9df; }
button.danger { background: var(--danger); }
button.danger:hover { background: #792b20; }
.files { list-style: none; padding: 0; margin: .75rem 0 0; border-top: 1px solid var(--edge); }
.files li, .empty { padding-block: 1rem; border-bottom: 1px solid var(--edge); }
.empty { margin-top: .75rem; border-top: 1px solid var(--edge); }
.meta { display: flex; flex-wrap: wrap; gap: .35rem 1.25rem; margin: .5rem 0 .35rem; font-size: .9rem; }
.meta dt { color: var(--muted); }
.meta dd { margin: 0; overflow-wrap: anywhere; font-variant-numeric: tabular-nums; }
.meta div { min-width: 0; }
.notice, .error { padding: .75rem 1rem; margin-block: 1rem; border: 1px solid var(--edge); border-radius: .3rem; background: var(--wash); }
.error { color: #7e2d21; border-color: #d2a295; background: #fcf0eb; }
.file-action { display: inline-flex; align-items: center; min-height: 2.75rem; }
@media (max-width: 49rem) { .workspace { grid-template-columns: minmax(0, 1fr); } main { padding-block: 1.75rem 3rem; } }
"""
STYLE_HASH = base64.b64encode(hashlib.sha256(CSS.encode()).digest()).decode()
HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
        f"form-action 'self'; style-src 'sha256-{STYLE_HASH}'"
    ),
    # no-referrer would suppress Origin for native HTML form submissions.
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
}


@asynccontextmanager
async def lifespan(application: FastAPI):
    with channel(GATEWAY_TARGET) as connection:
        application.state.gateway = rpc.GatewayStub(connection)
        yield


app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)


class WebError(Exception):
    def __init__(self, status: int, message: str):
        self.status = status
        self.message = message


def render(title: str, content: str, *, session: bool = False, status: int = 200) -> HTMLResponse:
    logout = '<form action="/logout" method="post"><button class="secondary">Sign out</button></form>' if session else ""
    return HTMLResponse(f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} · DCSM</title><style>{CSS}</style></head><body>
<a class="skip" href="#main">Skip to main content</a>
<header><div class="wrap mast"><a href="/" class="brand">DCSM File Storage</a>{logout}</div></header>
<main class="wrap" id="main" tabindex="-1">{content}</main></body></html>""", status, headers=HEADERS)


def redirect(location: str) -> RedirectResponse:
    return RedirectResponse(location, status_code=303, headers=HEADERS)


def session_token(request: Request) -> str:
    token = request.cookies.get(COOKIE, "")
    return token if SESSION_TOKEN.fullmatch(token) else ""


def require_session(request: Request) -> str:
    token = session_token(request)
    if not token:
        raise WebError(401, "Sign in to access your files.")
    return token


def check_origin(request: Request) -> None:
    # These are same-origin HTTPS forms. Do not trust Host or forwarded headers.
    if request.headers.getlist("origin") != [PUBLIC_ORIGIN]:
        raise WebError(403, "This form must be submitted from the configured DCSM website.")


def login_page(message: str = "", *, status: int = 200, invalid_credentials: bool = False) -> HTMLResponse:
    error = f'<p class="error" id="login-error" role="alert">{escape(message)}</p>' if message else ""
    invalid = ' aria-invalid="true" aria-describedby="login-error"' if invalid_credentials else ""
    return render("Sign in", f"""<section class="narrow" aria-labelledby="login-title">
<h1 id="login-title">Sign in</h1><p class="lead">Use your DCSM account to access shared files.</p>
{error}<form class="stack" action="/login" method="post">
<div><label for="username">Username</label><input id="username" name="username" autocomplete="username" required{invalid}></div>
<div><label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required{invalid}></div>
<div><button>Sign in</button></div></form></section>""", status=status)


@app.exception_handler(WebError)
async def error_page(request: Request, error: WebError) -> Response:
    if error.status == 401:
        response = login_page(error.message, status=401)
        if request.cookies.get(COOKIE):
            response.delete_cookie(COOKIE, **COOKIE_OPTIONS)
        return response
    title = {
        400: "Invalid request", 403: "Access denied", 404: "File not found", 409: "Request conflict",
        413: "File or form too large", 502: "Service error", 503: "Service unavailable",
        504: "Request timed out",
    }[error.status]
    return render(title, f"""<section class="narrow" aria-labelledby="problem-title">
<h1 id="problem-title">{title}</h1><p class="error" role="alert">{escape(error.message)}</p>
<a href="/">Return to files</a></section>""", session=bool(session_token(request)), status=error.status)


RPC_ERRORS = {
    grpc.StatusCode.UNAUTHENTICATED: (401, "Your session is no longer valid. Sign in again."),
    grpc.StatusCode.PERMISSION_DENIED: (403, "Your account is not allowed to do that."),
    grpc.StatusCode.NOT_FOUND: (404, "This file is not available."),
    grpc.StatusCode.INVALID_ARGUMENT: (400, "The file or its upload details were rejected."),
    grpc.StatusCode.RESOURCE_EXHAUSTED: (413, "The upload exceeds the allowed file size."),
    grpc.StatusCode.ALREADY_EXISTS: (409, "This operation conflicts with an existing record."),
    grpc.StatusCode.DATA_LOSS: (502, "A file integrity check failed. No file was downloaded."),
    grpc.StatusCode.UNAVAILABLE: (503, "The file service is currently unavailable."),
    grpc.StatusCode.DEADLINE_EXCEEDED: (504, "The file service did not respond in time."),
}
UNCERTAIN = {
    grpc.StatusCode.CANCELLED, grpc.StatusCode.UNKNOWN, grpc.StatusCode.INTERNAL,
    grpc.StatusCode.DEADLINE_EXCEEDED,
}


async def gateway(request: Request, method: str, message, *, token: str = ""):
    mutation = method in {"Upload", "Delete"}
    try:
        return await run_in_threadpool(
            getattr(request.app.state.gateway, method), message,
            timeout=MUTATION_TIMEOUT if mutation else RPC_TIMEOUT,
            metadata=(("x-dcsm-session", token),) if token else (),
        )
    except grpc.RpcError as exc:
        code = exc.code()
        if mutation and code in UNCERTAIN:
            status = 504 if code == grpc.StatusCode.DEADLINE_EXCEEDED else 502
            raise WebError(status, "The operation’s outcome is unknown. Check the file list before submitting again.") from exc
        if mutation and code == grpc.StatusCode.UNAVAILABLE:
            raise WebError(503, "The file service is unavailable. The operation may not have completed; check the file list before submitting again.") from exc
        if method == "Logout" and code in (UNCERTAIN | {grpc.StatusCode.UNAVAILABLE}):
            status = RPC_ERRORS.get(code, (502, ""))[0]
            raise WebError(status, "Sign-out could not be confirmed. Keep your account safe by trying to sign out again.") from exc
        status, detail = RPC_ERRORS.get(code, (502, "The file service could not complete this request."))
        raise WebError(status, detail) from exc


class FormTooLarge(MultiPartException):
    pass


class UploadParser(MultiPartParser):
    complete = False

    def on_end(self) -> None:
        self.complete = True

    async def parse(self):
        try:
            return await super().parse()
        except MultipartParseError as exc:
            # Starlette only closes partial files itself on MultiPartException.
            for file in self._files_to_close_on_error:
                file.close()
            raise MultiPartException("Invalid form.") from exc


async def limited_body(request: Request, limit: int):
    # Enforce the actual bytes as well as any Content-Length a client supplied.
    length = request.headers.get("content-length")
    if length is not None:
        try:
            declared = int(length)
        except ValueError as exc:
            raise MultiPartException("Invalid request size.") from exc
        if declared < 0:
            raise MultiPartException("Invalid request size.")
        if declared > limit:
            raise FormTooLarge("Request body is too large.")
    total = 0
    try:
        async for chunk in request.stream():
            total += len(chunk)
            if total > limit:
                raise FormTooLarge("Request body is too large.")
            yield chunk
    except ClientDisconnect as exc:
        # The multipart parser also closes partial uploads on MultiPartException.
        raise MultiPartException("Incomplete form.") from exc


def media_type(request: Request) -> str:
    return request.headers.get("content-type", "").split(";", 1)[0].strip().lower()


async def credentials(request: Request) -> pb.Credentials:
    if media_type(request) != "application/x-www-form-urlencoded":
        raise WebError(400, "Use the sign-in form to submit a username and password.")
    try:
        body = b"".join([chunk async for chunk in limited_body(request, FORM_LIMIT)])
        pairs = parse_qsl(body.decode("utf-8"), keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=2)
    except FormTooLarge as exc:
        raise WebError(413, "The sign-in form exceeds the allowed size.") from exc
    except (MultiPartException, ValueError) as exc:
        raise WebError(400, "The sign-in form could not be read.") from exc
    fields = dict(pairs)
    if fields.keys() != {"username", "password"} or not all(fields.values()):
        raise WebError(400, "Enter both a username and a password.")
    return pb.Credentials(**fields)


async def upload_form(request: Request) -> pb.UploadRequest:
    if media_type(request) != "multipart/form-data":
        raise WebError(400, "Use the upload form to choose a file and a label.")

    parser = UploadParser(
        request.headers, limited_body(request, LIMIT + MULTIPART_OVERHEAD),
        max_files=1, max_fields=1, max_part_size=1024,
    )
    try:
        form = await parser.parse()
    except FormTooLarge as exc:
        raise WebError(413, "The upload exceeds the allowed file size.") from exc
    except MultiPartException as exc:
        raise WebError(400, "The upload form could not be read.") from exc
    try:
        if not parser.complete:
            raise WebError(400, "The upload form is incomplete.")
        file, label = form.get("file"), form.get("label")
        if not isinstance(file, UploadFile) or not file.filename or not isinstance(label, str) or not label:
            raise WebError(400, "Choose one file and a label before uploading.")
        if file.size is not None and file.size > LIMIT:
            raise WebError(413, "The upload exceeds the allowed file size.")
        data = await file.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise WebError(413, "The upload exceeds the allowed file size.")
        digest = await run_in_threadpool(lambda: hashlib.sha256(data).hexdigest())
        return pb.UploadRequest(name=file.filename, label=label, size=len(data), sha256=digest, data=data)
    finally:
        await form.close()


def file_route(object_id: str, action: str) -> str:
    return f"/files/{quote(object_id, safe='')}/{action}"


def can_delete(identity: pb.Identity, meta: pb.Metadata) -> bool:
    return identity.role == "Contributor" and identity.clearance == meta.label and identity.username == meta.owner


def file_entry(identity: pb.Identity, meta: pb.Metadata) -> str:
    name = escape(meta.name)
    download = file_route(meta.id, "download")
    actions = f'<a class="file-action" href="{download}" aria-label="Download {name}">Download</a>'
    if can_delete(identity, meta):
        confirm = file_route(meta.id, "delete")
        actions += f'<a class="file-action" href="{confirm}" aria-label="Delete {name}">Delete</a>'
    return f"""<li><h3>{name}</h3><dl class="meta">
<div><dt>Label</dt><dd>{escape(meta.label)}</dd></div>
<div><dt>Owner</dt><dd>{escape(meta.owner)}</dd></div>
<div><dt>Size</dt><dd>{meta.size:,} B</dd></div>
<div><dt>Version</dt><dd>{meta.version}</dd></div></dl><div class="actions">{actions}</div></li>"""


def upload_panel(identity: pb.Identity) -> str:
    if identity.role != "Contributor":
        return '<section class="upload" aria-labelledby="upload-title"><h2 id="upload-title">Uploads</h2><p>Only contributors can upload files.</p></section>'
    label = escape(identity.clearance)
    return f"""<section class="upload" aria-labelledby="upload-title"><h2 id="upload-title">Upload a file</h2>
<form class="stack" action="/upload" method="post" enctype="multipart/form-data">
<div><label for="file">File</label><input id="file" name="file" type="file" required aria-describedby="file-limit">
<p class="help" id="file-limit">Maximum size: {LIMIT:,} bytes.</p></div>
<div><label for="label">Label</label><select id="label" name="label" aria-describedby="label-help" required>
<option value="{label}">{label}</option></select>
<p class="help" id="label-help">Uploads must match your clearance.</p></div>
<div><button>Upload file</button></div></form></section>"""


@app.get("/healthz")
async def healthz() -> Response:
    return PlainTextResponse("ok\n", headers=HEADERS)


@app.get("/login")
async def login_form(request: Request) -> Response:
    return redirect("/") if session_token(request) else login_page()


@app.post("/login")
async def login(request: Request) -> Response:
    check_origin(request)
    fields = await credentials(request)
    try:
        session = await gateway(request, "Login", fields)
    except WebError as exc:
        if exc.status == 401:
            return login_page("The username or password is incorrect.", status=401, invalid_credentials=True)
        raise
    response = redirect("/")
    response.set_cookie(COOKIE, session.token, **COOKIE_OPTIONS)
    return response


@app.post("/logout")
async def logout(request: Request) -> Response:
    check_origin(request)
    token = session_token(request)
    if token:
        try:
            await gateway(request, "Logout", pb.Empty(), token=token)
        except WebError as exc:
            if exc.status != 401:
                raise
    response = redirect("/login")
    response.delete_cookie(COOKIE, **COOKIE_OPTIONS)
    return response


@app.get("/")
async def catalog(request: Request) -> Response:
    token = session_token(request)
    if not token:
        return redirect("/login")
    identity = await gateway(request, "WhoAmI", pb.Empty(), token=token)
    result = await gateway(request, "List", pb.Empty(), token=token)
    if result.objects:
        files = '<ul class="files">' + "".join(file_entry(identity, meta) for meta in result.objects) + "</ul>"
    else:
        empty_help = " Choose a file in the upload form to add one." if identity.role == "Contributor" else ""
        files = f'<p class="empty">No files are visible to your account yet.{empty_help}</p>'
    notice = {"uploaded": "File uploaded.", "deleted": "File deleted."}.get(request.query_params.get("notice"))
    message = f'<p class="notice" role="status">{notice}</p>' if notice else ""
    return render("Files", f"""<h1>Files</h1>
<p class="lead">Signed in as <strong>{escape(identity.username)}</strong> · {escape(identity.role)} · {escape(identity.clearance)} clearance</p>
{message}<div class="workspace"><section aria-labelledby="files-title"><h2 id="files-title">Shared files</h2>
{files}</section>{upload_panel(identity)}</div>""", session=True)


@app.post("/upload")
async def upload(request: Request) -> Response:
    check_origin(request)
    token = require_session(request)
    await gateway(request, "Upload", await upload_form(request), token=token)
    return redirect("/?notice=uploaded")


@app.get("/files/{object_id}/download")
async def download(request: Request, object_id: str) -> Response:
    result = await gateway(request, "Download", pb.ObjectId(id=object_id), token=require_session(request))
    name = quote(re.sub(r"[\x00-\x1f\x7f/\\]", "_", result.meta.name), safe="")
    return Response(result.data, media_type="application/octet-stream", headers={
        **HEADERS, "Content-Disposition": f"attachment; filename=\"download\"; filename*=UTF-8''{name}",
    })


@app.get("/files/{object_id}/delete")
async def delete_confirmation(request: Request, object_id: str) -> Response:
    token = require_session(request)
    identity = await gateway(request, "WhoAmI", pb.Empty(), token=token)
    result = await gateway(request, "List", pb.Empty(), token=token)
    meta = next((entry for entry in result.objects if entry.id == object_id), None)
    if meta is None:
        raise WebError(404, "This file is not available.")
    if not can_delete(identity, meta):
        raise WebError(403, "Your account is not allowed to delete this file.")
    return render("Delete file", f"""<section class="narrow" aria-labelledby="delete-title">
<h1 id="delete-title">Delete file?</h1>
<p>You’re about to delete <strong>{escape(meta.name)}</strong> from shared storage. This can’t be undone.</p>
<form class="stack" action="{file_route(object_id, 'delete')}" method="post"><div class="actions">
<a class="button secondary" href="/">Cancel</a><button class="danger">Delete file</button>
</div></form></section>""", session=True)


@app.post("/files/{object_id}/delete")
async def delete(request: Request, object_id: str) -> Response:
    check_origin(request)
    await gateway(request, "Delete", pb.ObjectId(id=object_id), token=require_session(request))
    return redirect("/?notice=deleted")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8080, proxy_headers=False)
