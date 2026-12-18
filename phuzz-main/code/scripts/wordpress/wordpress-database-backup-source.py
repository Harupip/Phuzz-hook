"""Read a local Compose database's identity and export SQL without text transcoding.

Called by the standalone PowerShell backup helper. Docker stderr is kept out of
the reports because the commands can encounter private database configuration.
"""

import json
import re
import subprocess
import sys
from pathlib import Path


COMPOSE_FILE = Path(__file__).resolve().parents[2] / "docker-compose.yml"


def run_compose(args, *command, timeout=60, output=None):
    return subprocess.run(
        [*args, *command], stdout=output if output is not None else subprocess.PIPE,
        stderr=subprocess.DEVNULL, timeout=timeout, check=True,
    ).stdout


def local_compose(args):
    # The first Compose file must be this checkout's database definition.
    if args[:2] != ["docker", "compose"]:
        raise ValueError("Expected docker compose arguments")
    options = args[2:]
    if len(options) % 2:
        raise ValueError("Expected Compose options with values")
    files = []
    validated = args[:2]
    for option, value in zip(options[::2], options[1::2]):
        if not value or value.startswith("-"):
            raise ValueError("Invalid Compose option value")
        if option in ("-f", "--file"):
            value = str(Path(value).resolve())
            files.append(value)
        elif option not in ("-p", "--project-name"):
            raise ValueError("Unexpected Compose option")
        validated.extend((option, value))
    if not files:
        validated.extend(("-f", str(COMPOSE_FILE)))
    elif Path(files[0]) != COMPOSE_FILE:
        raise ValueError("Unexpected Compose file")
    return validated


def database_identity(args):
    config = json.loads(run_compose(args, "config", "--format", "json"))
    environment = config["services"]["db"]["environment"]
    if environment["MYSQL_DATABASE"] != "db":
        raise ValueError("Unexpected database name")
    prefix = run_compose(
        args, "exec", "-T", "web", "php", "/var/www/html/wp-cli.phar", "config", "get",
        "table_prefix", "--type=variable", "--path=/var/www/html", "--allow-root",
    ).decode("utf-8").strip()
    if not re.fullmatch(r"[A-Za-z0-9_]+", prefix):
        raise ValueError("Invalid WordPress table prefix")
    query = f"SELECT option_value FROM `{prefix}options` WHERE option_name = 'siteurl' LIMIT 1"
    siteurl = run_compose(
        args, "exec", "-T", "db", "sh", "-c",
        'test "$MYSQL_DATABASE" = db && MYSQL_PWD="$MYSQL_PASSWORD" mysql '
        '--user="$MYSQL_USER" --database=db --batch --skip-column-names -e "$1"',
        "sh", query,
    ).decode("utf-8").strip()
    if not siteurl or "\n" in siteurl:
        raise ValueError("Could not establish WordPress site URL")
    return {
        "compose_project": config["name"], "compose_file": str(COMPOSE_FILE),
        "database": "db", "table_prefix": prefix, "siteurl": siteurl,
    }


def export_database(args, destination):
    # SQL stays in the private partial file. Keep its original bytes on both
    # Windows PowerShell and PowerShell 7 (native redirection differs by version).
    with destination.open("xb") as output:
        run_compose(
            args, "exec", "-T", "db", "sh", "-c",
            'test "$MYSQL_DATABASE" = db && MYSQL_PWD="$MYSQL_PASSWORD" mysqldump '
            '--user="$MYSQL_USER" --single-transaction --quick --skip-lock-tables '
            '--no-tablespaces --comments --dump-date --default-character-set=utf8mb4 db',
            timeout=600, output=output,
        )


def main():
    try:
        if sys.argv[1] == "identity":
            print(json.dumps(database_identity(local_compose(sys.argv[2:]))))
        elif sys.argv[1] == "dump":
            export_database(local_compose(sys.argv[3:]), Path(sys.argv[2]))
        else:
            return 1
    except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
