"""gcu_mcp - MCP server package for the GCU direct UART link.

Layers (PLAN_AND_SECURITY.md section 2):
- wire      CRC32C / vendor CRC32 / COBS / frame build+parse (confirmed 06.12)
- pb        minimal protobuf walk/build (no codegen; vectors = wire log)
- commands  payload builders + response decoders + command blacklist
- journal   append-only TX/RX dump
- safeguards confirm gate + backup-before-write (Rule #2)
- transport serial link with timeouts, single-owner semantics, journal
- faulttable fault-code table parser (out/docs_mirror/text/faults.txt)
- configdecode structural protobuf dump of config segments
- server    MCPServer (v2) tool/resource registration
- server_instructions  the behavioral contract handed to MCP clients
- __main__  CLI entry point (python -m gcu_mcp --port COMx)

The wire vectors in tests/test_*.py are the contract confirmed against the
bench unit on 06.12.2026 (PROTOCOL_GCU.md sections 6/6.1/
6.2/6.3). Do not change them without a new wire capture.
"""

__version__ = "0.1.0"