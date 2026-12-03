"""Entry point: same contract as the kagent LangGraph sample.

materialize_from_bootstrap("/config") fetches the revision's bootstrap bundle and writes
/config/config.json and /config/agent-card.json. KAgentApp serves A2A over gRPC on the
configured address (default [::]:80) and answers GET /readyz on 8081.
"""

import json
import logging
import time
from pathlib import Path

_t0 = time.monotonic()

from kagent.core import KAgentConfig, materialize_from_bootstrap  # noqa: E402
from kagent.langgraph import KAgentApp  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s")
log = logging.getLogger("deep_research")


def main():
    materialize_from_bootstrap("/config")
    agent_card = json.loads(Path("/config/agent-card.json").read_text())
    config = KAgentConfig.from_file()

    from agent import graph  # imported after bootstrap so the timing line below covers it

    app = KAgentApp(graph=graph, agent_card=agent_card, config=config, tracing=True)
    server = app.build()
    log.info("startup_seconds=%.3f (imports, bootstrap, graph build)", time.monotonic() - _t0)
    server.run()


if __name__ == "__main__":
    main()
