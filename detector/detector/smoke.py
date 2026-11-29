"""Exercise real detector startup and inference during the runtime image build."""

import asyncio
import os

from .app import AnalyzeRequest, analyze, app, health
from .entities import COST_FLOOR, EMAIL_ADDRESS, PERSON


async def main() -> None:
    expected_backend = os.environ.get("DETECTOR_BACKEND", "astrlink").strip().lower()
    async with app.router.lifespan_context(app):
        actual_backend = health().get("backend")
        if actual_backend != expected_backend:
            raise RuntimeError(
                f"The runtime image expected backend={expected_backend!r}, got {actual_backend!r}"
            )

        text = "Hi Sarah Miller, contact 张伟 at alice@example.com, BOM成本 72元."
        entities = analyze(AnalyzeRequest(text=text))
        for entity_type, value in (
            (EMAIL_ADDRESS, "alice@example.com"),
            (PERSON, "张伟"),
            (COST_FLOOR, "72元"),
        ):
            if not any(
                entity.entity_type == entity_type and text[entity.start : entity.end] == value
                for entity in entities
            ):
                raise RuntimeError(f"Runtime inference did not detect {entity_type}: {value}")

    print(f"Detector runtime smoke check passed ({actual_backend} startup and bilingual inference)")


if __name__ == "__main__":
    asyncio.run(main())
