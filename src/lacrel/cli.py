"""Command line: lacrel collect | package."""
import os
import shutil
from datetime import UTC, datetime
from pathlib import Path

import click

from . import __version__
from .collectors import litellm
from .errors import EvidenceError
from .package import build
from .scrub import Scrubber
from .store import Store

PathArg = click.Path(path_type=Path)


class _DataError(click.ClickException):
    exit_code = 1

    def show(self, file=None):
        click.echo(f"error: {self.message}", err=True)


class _Group(click.Group):
    def invoke(self, ctx):
        try:
            return super().invoke(ctx)
        except EvidenceError as exc:
            raise _DataError(str(exc)) from exc


@click.group(cls=_Group)
@click.version_option(__version__, prog_name="lacrel")
def cli():
    """Seal AI agent run records into a verifiable evidence package."""


@cli.command()
@click.argument("log", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--source", type=click.Choice(["litellm"]), required=True)
@click.option("--store", type=PathArg, required=True, help="Store directory (created if missing).")
@click.option("--scrub-patterns", type=click.Path(exists=True, dir_okay=False, path_type=Path),
              help="Extra redaction regexes, one per line.")
@click.option("--digest-only", is_flag=True, help="Keep only digests of prompts and responses.")
def collect(log, source, store, scrub_patterns, digest_only):
    """Normalize and scrub a source log into the store."""
    scrubber = Scrubber.default()
    if scrub_patterns:
        scrubber = scrubber.with_file(scrub_patterns)
    added = Store(store).add(litellm.read_log(log, scrubber, digest_only), {"source": "litellm", "tenant": None})
    click.echo(f"{added} new events in {store}")


def _default_date() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    try:
        when = datetime.fromtimestamp(int(epoch), UTC) if epoch else datetime.now(UTC)
    except ValueError:
        raise EvidenceError(f"bad SOURCE_DATE_EPOCH {epoch!r}") from None
    return when.strftime("%Y%m%d")


@cli.command()
@click.argument("store", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--name", required=True, help="Package name, e.g. longhorn-demo.")
@click.option("--out", type=PathArg, required=True, help="Directory to write the package in.")
@click.option("--data-class", required=True, help="Stated in README.txt, e.g. fictional-demo.")
@click.option("--date", help="Seal date YYYYMMDD. Default: SOURCE_DATE_EPOCH, else today (UTC).")
@click.option("--mappings", type=click.Path(exists=True, file_okay=False, path_type=Path),
              help="Directory of control-mapping *.yaml files to include.")
@click.option("--signer-identity", help="Signer identity named in README.txt.")
@click.option("--signer-issuer", help="OIDC issuer URL named in README.txt.")
@click.option("--sign", is_flag=True, help="Sign manifest.json with sigstore (network).")
def package(store, name, out, data_class, date, mappings, signer_identity, signer_issuer, sign):
    """Seal a store into a dated, hash-chained package."""
    if bool(signer_identity) != bool(signer_issuer):
        raise click.UsageError("--signer-identity and --signer-issuer go together")
    if sign and not signer_identity:
        raise click.UsageError("--sign needs --signer-identity and --signer-issuer")
    signer = (signer_identity, signer_issuer) if signer_identity else None
    pkg = build(store, name=name, out=out, data_class=data_class,
                date=date or _default_date(), mappings=mappings, signer=signer)
    if sign:
        from .sign import sign_manifest
        try:
            sign_manifest(pkg, signer_identity, signer_issuer)
        except BaseException:
            # README.txt promises a signature; never leave a package that lacks it.
            shutil.rmtree(pkg)
            raise
    click.echo(str(pkg))


def main():
    cli()
