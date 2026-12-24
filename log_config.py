#libraries
import json
import logging
import os
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path

#config
BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = BASE_DIR / "logs"

LOG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
LOG_DIR.chmod(0o700)

#JSON formatter class
class JSONFormatter(logging.Formatter):

    def format(self, record):
        log_entry = {
            "timestamp": datetime.fromtimestamp(
                record.created, timezone.utc
            ).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": record.levelname,
            "event": record.getMessage(),
        }

        event_data = getattr(record, "event_data", {})
        reserved_fields = {"timestamp", "level", "event", "exception"}

        for key, value in event_data.items():
            if key not in reserved_fields:
                log_entry[key]=value

        if record.exc_info:
            log_entry["exception"] = self.formatException(
                record.exc_info
            )

        return json.dumps(log_entry, ensure_ascii=True, default=str)


#create log files with restricted permissions
class SecureRotatingFileHandler(RotatingFileHandler):

    def _open(self):
        stream = super()._open()
        os.chmod(self.baseFilename, 0o600)
        return stream


#create & configure a logger
def get_logger(name, filename, level=logging.INFO):

    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False

    if not logger.handlers:
        handler = SecureRotatingFileHandler(
            LOG_DIR / filename,
            maxBytes=10*1024*1024,
            backupCount=10,
            encoding="utf-8"
        )

        handler.setFormatter(JSONFormatter())
        logger.addHandler(handler)

    return logger

#helper func to decide which logger, security level, event
def log_event(logger, level, event, exc_info=None, **fields):
    logger.log(
        level,
        event,
        extra={"event_data": fields},
        exc_info=exc_info
    )
