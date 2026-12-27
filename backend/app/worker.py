from __future__ import annotations

import asyncio
import logging
import os
import signal

from .config import Settings
from .db import Database
from .service import execute_scan


async def run_worker(settings: Settings | None = None) -> None:
    settings = settings or Settings.from_env()
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    db = Database(settings.database_path)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    logging.getLogger("dust_panel.worker").info("worker started")
    while not stop.is_set():
        scan_ids = db.queued_scan_ids()
        if scan_ids:
            await asyncio.gather(
                *(execute_scan(db, settings, scan_id) for scan_id in scan_ids)
            )
        else:
            try:
                await asyncio.wait_for(stop.wait(), timeout=2)
            except TimeoutError:
                pass
    logging.getLogger("dust_panel.worker").info("worker stopped")


def main() -> None:
    asyncio.run(run_worker())


if __name__ == "__main__":
    main()
