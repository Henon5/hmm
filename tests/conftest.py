import os
os.environ["PHONEREMOTE_NO_ADMIN"] = "1"

# Safety: the test suite must never write to the real settings / history / log files.
# PhoneRemote.py honours these env vars (see _app_paths()).
import tempfile
_TMP = tempfile.mkdtemp(prefix="phoneremote-tests-")
os.environ["PHONEREMOTE_SETTINGS_FILE"] = os.path.join(_TMP, "settings.json")
os.environ["PHONEREMOTE_HISTORY_FILE"] = os.path.join(_TMP, "history.txt")
os.environ["PHONEREMOTE_LOG_FILE"] = os.path.join(_TMP, "test.log")
