"""Records keep argument values with credentials masked (audit_minimize.mask_credentials)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "gateway"))
from app.audit_minimize import SECRET_MARK, arguments_digest, credential_name, mask_credentials  # noqa: E402

args = {"query": "list repos", "apiKey": "abc123secretvalue", "headers": {"Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"},
        "note": "use password=hunter2!! for the box", "author": "Kim", "url": "https://x.test/cb?access_token=zzzzzzzz",
        "items": [{"client_secret": "s3cr3t-value"}], "count": 3}
masked = mask_credentials(args)
assert masked["query"] == "list repos" and masked["author"] == "Kim" and masked["count"] == 3, masked
assert masked["apiKey"] == SECRET_MARK and masked["headers"]["Authorization"] == SECRET_MARK, masked
assert masked["items"][0]["client_secret"] == SECRET_MARK, masked
assert "hunter2" not in masked["note"] and SECRET_MARK in masked["note"], masked["note"]
assert "zzzzzzzz" not in masked["url"], masked["url"]
header = mask_credentials({"text": "Authorization: Bearer abcdefghijkl"})["text"]
assert header == f"Authorization: Bearer {SECRET_MARK}", header
note = mask_credentials({"t": "(password=Hunter2Secret99 · Authorization: Bearer mintTESTtoken0123456789)"})["t"]
assert "Hunter2Secret99" not in note and "mintTESTtoken" not in note, note
assert mask_credentials({"blob": "opaque-leak-1234"}, whole={"opaque-leak-1234"})["blob"] == SECRET_MARK
assert args["apiKey"] == "abc123secretvalue", "the original is not changed"
assert all(credential_name(k) for k in ("api_key", "accessToken", "client-secret", "PASSWORD", "session_id"))
assert not any(credential_name(k) for k in ("author", "authority_url", "tokenizer_name", "path"))
assert arguments_digest(args) != arguments_digest({**args, "apiKey": "other"}), "the digest binds the original value"
print("PASS credential_mask_check")
