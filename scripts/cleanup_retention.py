from __future__ import annotations

from phoenix_ai import create_app
from phoenix_ai.services.maintenance import run_retention_cleanup


def main() -> None:
    app = create_app()
    with app.app_context():
        result = run_retention_cleanup(retention_days=app.config["RETENTION_DAYS"])
        print(result)


if __name__ == "__main__":
    main()
