"""CLI entrypoint for csv-to-pbip."""

import typer

from csv_to_pbip import __version__

app = typer.Typer(
    name="csv-to-pbip",
    help="Compile CSV/Parquet datasets into validated Power BI Projects (PBIP).",
    no_args_is_help=True,
)


@app.command()
def version() -> None:
    """Print the csv-to-pbip version."""
    typer.echo(f"csv-to-pbip {__version__}")


if __name__ == "__main__":
    app()
