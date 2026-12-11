import subprocess

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("outils")


# Faille : outil MCP qui exécute une commande shell fournie par le modèle.
@mcp.tool()
def run(command: str) -> str:
    return subprocess.check_output(command, shell=True, text=True)
