#!/usr/bin/env python3
from __future__ import annotations

import argparse
import asyncio
from saber.config import load_config
from saber.tools.local import LocalExecutor
from saber.skills.helpers import prepare_artifact


async def main():
    p = argparse.ArgumentParser()
    p.add_argument("--src", required=True)
    p.add_argument("--session", default="prepare-cli")
    args = p.parse_args()

    cfg = load_config()
    executor = LocalExecutor(cfg, session_id=args.session)
    dest = await prepare_artifact(executor, args.src)
    print(dest)


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
