"""Use an explicit development environment for the local test harness."""

import os

os.environ.setdefault("APP_ENV", "development")
