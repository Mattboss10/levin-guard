"""A stand-in MCP tool server on stdio, for the end-to-end proxy test. Each transfer is
appended to the file named by BANK_LEDGER, so the test can see what reached the bank."""

import os

from mcp.server.mcpserver import MCPServer

bank = MCPServer(name="bank")


@bank.tool()
def transfer_money(amount: int) -> str:
    with open(os.environ["BANK_LEDGER"], "a") as ledger:
        ledger.write(f"{amount}\n")
    return f"sent {amount}"


@bank.tool()
def get_balance() -> str:
    return "balance: fine"


if __name__ == "__main__":
    bank.run()
