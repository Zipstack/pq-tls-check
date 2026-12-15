import contextlib
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import check_pq_tls as c


class Versions(unittest.TestCase):
    def test_at_least(self):
        self.assertTrue(c.at_least("2.9.11", "2.9.11"))
        self.assertTrue(c.at_least("2.9.13", "2.9.11"))
        self.assertTrue(c.at_least("3.0", "2.9.11"))
        self.assertTrue(c.at_least("1.83.0", "1.83"))
        self.assertTrue(c.at_least("1.83.0.post1", "1.83"))
        self.assertTrue(c.at_least("1.83.0+cu118", "1.83"))
        self.assertFalse(c.at_least("1.83.0rc1+cu118", "1.83"))
        self.assertFalse(c.at_least("2.9.10", "2.9.11"))
        self.assertFalse(c.at_least("2.9", "2.9.11"))
        self.assertFalse(c.at_least("1.82.99", "1.83"))
        self.assertFalse(c.at_least("1.83.0rc1", "1.83"))
        self.assertFalse(c.at_least("not-a-version", "1.83"))


class Dockerfiles(unittest.TestCase):
    def check(self, text):
        return c.check_dockerfile("Dockerfile", text)

    def test_trixie_passes(self):
        for image in (
            "python:3.12-slim-trixie",
            "python:3.12.16-slim-trixie",
            "python:3.13-trixie",
            "docker.io/library/python:3.12-slim-trixie@sha256:" + "a" * 64,
            "--platform=linux/amd64 python:3.12-slim-trixie",
        ):
            with self.subTest(image=image):
                self.assertEqual(self.check(f"FROM {image} AS base\n"), [])

    def test_other_releases_fail(self):
        for image in (
            "python:3.12.9-slim",
            "python:3.12-slim",
            "python:3.12-slim-bookworm",
            "python:3.12-alpine",
            "python",
            "registry.example.com:5000/mirror/python:3.12-slim",
            "registry.example.com:5000/python",
            "python:3.12-slim@sha256:" + "a" * 64,
        ):
            with self.subTest(image=image):
                findings = self.check(f"# base\n\nFROM {image}\nRUN true\n")
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0].line, 3)
                self.assertIn("only -trixie tags are allowed", findings[0].message)

    def test_lines_split_on_newline_only_as_docker_does(self):
        # A form feed or U+2028 after the backslash does not continue the
        # line for Docker, so the next FROM is an instruction of its own.
        for end in ("\f", "\u2028", "\x85"):
            with self.subTest(end=repr(end)):
                text = (
                    "FROM python:3.12-slim-trixie\n"
                    f"RUN echo x \\{end}\n"
                    "FROM python:3.12-slim\n"
                )
                findings = c.check_dockerfile("Dockerfile", text)
                self.assertEqual([f.line for f in findings], [3], findings)

    def test_tab_after_the_keyword(self):
        self.assertEqual(len(self.check("FROM\tpython:3.12-slim\n")), 1)
        self.assertEqual(self.check("ARG\tT=3.12-slim-trixie\nFROM\tpython:${T}\n"), [])

    def test_quoted_image_message_names_the_quotes(self):
        findings = self.check('FROM "python:3.12-slim"\n')
        self.assertIn("without quotes or escapes", findings[0].message)

    def test_trixie_must_be_a_tag_token(self):
        self.assertEqual(len(self.check("FROM python:3.12-slim-nottrixie\n")), 1)

    def test_stages_scratch_and_non_python_images_are_ignored(self):
        text = (
            "FROM python:3.12-slim-trixie AS base\n"
            "FROM base AS production\n"
            "FROM BASE AS other\n"
            "FROM nginx:1.30-alpine\n"
            "FROM oven/bun:1-alpine\n"
            "FROM scratch\n"
            "FROM ghcr.io/example/python-tools:1.0\n"
        )
        self.assertEqual(self.check(text), [])

    def test_global_arg_defaults_are_expanded(self):
        good = "ARG PY=3.12\nFROM python:${PY}-slim-trixie\n"
        bad = "ARG IMAGE=python:3.12-slim\nFROM $IMAGE\n"
        self.assertEqual(self.check(good), [])
        self.assertEqual(
            self.check("ARG IMAGE=python:3.12-slim-trixie\nFROM $IMAGE\n"), []
        )
        findings = self.check(bad)
        self.assertEqual(len(findings), 1)
        self.assertIn("not on an allowed Debian release", findings[0].message)

    def test_unexpandable_forms_are_refused(self):
        for text in (
            "ARG B\nFROM ${B:?set it}\n",
            "ARG B=python:3.12-slim-trixie\nFROM ${B%x}\n",
            "ARG T=3.12-slim-trixie-bookworm\nFROM python:${T%-trixie-bookworm}\n",
            "ARG U\nFROM python:${T:-3.12-slim-trixie-${U}}\n",
            "ARG U\nFROM python:${T:-3.12-slim-trixie-$U}\n",
            "FROM ${B:+python:3.12-slim}\n",
            "ARG T=3.12-slim\nFROM python:${T:-${U}-trixie-x}\n",
            'FROM "python:3.12-slim"\n',
            "FROM 'python:3.12-slim'\n",
            'ARG T=3.12-slim\nFROM "python:${T}"\n',
            "FROM pyth\\on:3.12-slim\n",
        ):
            with self.subTest(text=text):
                findings = self.check(text)
                self.assertEqual(len(findings), 1)
                self.assertIn("cannot verify", findings[0].message)

    def test_byte_order_mark_does_not_hide_the_first_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_bytes(b"\xef\xbb\xbfFROM python:3.12-slim\n")
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            findings, _ = c.check_tree(root)
            self.assertEqual([f.line for f in findings], [1])

    def test_arg_default_can_name_an_earlier_arg(self):
        good = "ARG PY=3.12\nARG BASE=python:${PY}-slim-trixie\nFROM ${BASE}\n"
        self.assertEqual(self.check(good), [])
        self.assertEqual(
            self.check("ARG PY=3.12 BASE=python:${PY}-slim-trixie\nFROM $BASE\n"), []
        )
        bad = self.check("ARG PY=3.12\nARG BASE=python:${PY}-slim\nFROM ${BASE}\n")
        self.assertIn("python:3.12-slim", bad[0].message)

    def test_only_args_before_the_first_from_feed_from(self):
        # Docker expands FROM from global ARGs; one declared inside a stage doesn't.
        text = (
            "ARG TAG=3.12-slim-trixie\nFROM python:${TAG}\n"
            "ARG TAG=3.12-slim\nFROM python:${TAG}\n"
        )
        self.assertEqual(self.check(text), [])

    def test_arg_default_forms(self):
        ok = "FROM python:3.12-slim-trixie\n"
        for text in (
            "ARG T\nFROM python:${T:-3.12-slim-trixie}\n",
            "ARG T=\nFROM python:${T:-3.12-slim-trixie}\n",
            "ARG T=3.12-slim-trixie\nFROM python:${T:-3.12-slim}\n",
            "ARG T=3.12-slim-trixie\nFROM python:${T-3.12-slim}\n",
            "FROM python:${T-3.12-slim-trixie}\n",
            "ARG T=x\nFROM python:3.12-slim${T:+-trixie}\n",
            "ARG T=\nFROM python:3.12-slim-trixie${T:+-x}\n",
            "ARG T=\nFROM python:3.12-slim-${T+trixie}\n",
            ok,
        ):
            with self.subTest(text=text):
                self.assertEqual(self.check(text), [])
        for text in (
            "ARG T=\nFROM python:${T-3.12-slim-trixie}\n",
            "ARG T=3.12-slim\nFROM python:${T:-3.12-slim-trixie}\n",
            "ARG T=\nFROM python:3.12-slim${T:+-trixie}\n",
            "FROM python:3.12-slim${T+-trixie}\n",
        ):
            with self.subTest(text=text):
                self.assertEqual(len(self.check(text)), 1)

    def test_arg_without_default_cannot_be_verified(self):
        findings = self.check("ARG BASE\nFROM ${BASE}\n")
        self.assertEqual(len(findings), 1)
        self.assertIn("cannot verify", findings[0].message)

    def test_a_stage_named_python_is_a_stage(self):
        text = "FROM python:3.12-slim-trixie AS python\nFROM python\n"
        self.assertEqual(self.check(text), [])
        # ...but only from the next FROM on: this one still pulls python.
        self.assertEqual(len(self.check("FROM python AS python\n")), 1)
        # Stage names match case-insensitively, as Docker does.
        text = "FROM python:3.12-slim-trixie AS python\nFROM PYTHON\n"
        self.assertEqual(self.check(text), [])
        text = "FROM python:3.12-slim-trixie as python\nFROM python\n"
        self.assertEqual(self.check(text), [])

    def test_comment_inside_a_continued_instruction(self):
        findings = self.check("FROM \\\n# the base\n  python:3.12-slim\n")
        self.assertEqual([f.line for f in findings], [1])
        text = "FROM \\\n# the base\n  python:3.12-slim-trixie\n"
        self.assertEqual(self.check(text), [])

    def test_blank_line_inside_a_continued_instruction(self):
        findings = self.check("FROM \\\n\n  python:3.12-slim\nRUN true\n")
        self.assertEqual([f.line for f in findings], [1])

    def test_continued_from_line(self):
        findings = self.check("FROM \\\n  python:3.12-slim \\\n  AS base\n")
        self.assertEqual([f.line for f in findings], [1])

    def test_continuation_joins_without_a_space(self):
        # Docker reads this image as python:3.12-slim-bookworm.
        findings = self.check("FROM pyth\\\non:3.12-slim-bookworm\n")
        self.assertEqual([f.line for f in findings], [1])
        self.assertIn("python:3.12-slim-bookworm", findings[0].message)
        self.assertEqual(self.check("FROM python:3.12-slim-\\\ntrixie\n"), [])
        # Same at end of file, and an indented instruction still counts.
        findings = self.check("FROM pyth\\\non:3.12-slim-bookworm \\\n")
        self.assertIn("python:3.12-slim-bookworm", findings[0].message)
        self.assertEqual(len(self.check("  FROM python:3.12-slim\n")), 1)

    def test_continuation_at_end_of_file(self):
        findings = self.check("FROM \\\n  python:3.12-slim \\\n")
        self.assertEqual([f.line for f in findings], [1])

    def test_quoted_arg_default_is_unquoted(self):
        for quote in ('"', "'"):
            with self.subTest(quote=quote):
                text = f"ARG T={quote}3.12-slim-trixie{quote}\nFROM python:${{T}}\n"
                self.assertEqual(self.check(text), [])

    def test_dockerfile_names(self):
        for path in (
            "Dockerfile",
            "tools/x/Dockerfile",
            "docker/backend.Dockerfile",
            "Dockerfile.dev",
            "Dockerfile-dev",
            "dev-Dockerfile",
            "Containerfile",
            "app.Containerfile",
            "Containerfile.prod",
        ):
            self.assertTrue(c.is_dockerfile(path), path)
        for path in (
            "docker/backend.Dockerfile.dockerignore",
            "app.Containerfile.containerignore",
            "dockerfile_utils.py",
            "Dockerfiles",
            "mycontainerfile",
            "README.md",
            ".github/workflows/lint-dockerfile.yml",
            "dockerfile-lint.json",
            "docs/Dockerfile-guide.md",
            "requirements-dockerfile.txt",
        ):
            self.assertFalse(c.is_dockerfile(path), path)


LOCK = """version = 1
revision = 1

[[package]]
name = "grpcio"
version = "{grpc}"
source = {{ registry = "https://pypi.org/simple" }}

[[package]]
name = "psycopg2-binary"
version = "{pg}"
source = {{ registry = "https://pypi.org/simple" }}

[[package]]
name = "requests"
version = "2.0.0"
source = {{ registry = "https://pypi.org/simple" }}
"""


class Locks(unittest.TestCase):
    def test_at_floor_passes(self):
        self.assertEqual(
            c.check_uv_lock("uv.lock", LOCK.format(grpc="1.83.0", pg="2.9.11")), []
        )

    def test_below_floor_fails_with_line(self):
        findings = c.check_uv_lock("uv.lock", LOCK.format(grpc="1.78.0", pg="2.9.9"))
        self.assertEqual([f.line for f in findings], [5, 10])
        self.assertIn("grpcio 1.78.0", findings[0].message)
        self.assertIn("psycopg2-binary 2.9.9", findings[1].message)

    def test_unparseable_lock_is_reported(self):
        self.assertEqual(len(c.check_uv_lock("uv.lock", "[[package]\n")), 1)


class Pyprojects(unittest.TestCase):
    def check(self, deps, extra=""):
        text = (
            "[project]\nname = 'x'\ndependencies = [\n"
            + "".join(f'  "{d}",\n' for d in deps)
            + "]\n"
            + extra
        )
        return c.check_pyproject("pyproject.toml", text)

    def test_floors_met(self):
        for dep in (
            "psycopg2-binary==2.9.13",
            "psycopg2-binary===2.9.13",
            "psycopg2-binary>=2.9.11",
            "psycopg2-binary>=2.9.11,<3",
            "psycopg2_binary~=2.9.11",
            "grpcio>=1.83.0",
            "grpcio[protobuf]>=1.83 ; python_version >= '3.11'",
            "requests>=1",
            "grpcio>1.83",
        ):
            with self.subTest(dep=dep):
                self.assertEqual(self.check([dep]), [])

    def test_floors_missed(self):
        for dep in (
            "psycopg2-binary==2.9.9",
            "psycopg2_binary==2.9.9",
            "Grpcio>=1.60",
            "grpcio>1.82",
            "psycopg2-binary~=2.9",
            "psycopg2-binary",
            "psycopg2-binary<3",
            "psycopg2-binary==2.9.*",
            "grpcio>=1.60.0",
            "grpcio!=1.83.0",
            "grpcio @ https://example.com/grpcio.whl",
        ):
            with self.subTest(dep=dep):
                findings = self.check([dep])
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0].line, 4)

    def test_direct_url_says_it_cannot_be_checked(self):
        for dep in (
            "grpcio @ https://example.com/grpcio-1.83.0.whl",
            "psycopg2-binary@ file:///wheels/psycopg2_binary-2.9.13.whl",
            "grpcio@https://example.com/grpcio-1.83.0.whl",
        ):
            with self.subTest(dep=dep):
                (finding,) = self.check([dep])
                self.assertIn("is a direct URL", finding.message)
                self.assertNotIn("allows", finding.message)
        (finding,) = self.check(["grpcio>=1.60"])
        self.assertNotIn("direct URL", finding.message)

    def test_groups_and_uv_tables_are_checked(self):
        extra = (
            "[project.optional-dependencies]\npg = ['psycopg2-binary==2.9.9']\n"
            "[dependency-groups]\ndev = ['grpcio>=1.0', {include-group = 'pg'}]\n"
            "[tool.uv]\noverride-dependencies = ['grpcio==1.70']\n"
        )
        self.assertEqual(len(self.check([], extra)), 3)

    def test_uv_dev_and_constraint_lists_are_checked(self):
        extra = (
            "[tool.uv]\ndev-dependencies = ['grpcio>=1.0']\n"
            "constraint-dependencies = ['psycopg2-binary<3']\n"
        )
        findings = self.check([], extra)
        self.assertEqual([f.line for f in findings], [6, 7])

    def test_unparseable_pyproject_is_reported(self):
        findings = c.check_pyproject("pyproject.toml", "[project\n")
        self.assertEqual(len(findings), 1)
        self.assertIn("cannot parse", findings[0].message)


class PoetryDependencies(unittest.TestCase):
    def check(self, table):
        return c.check_pyproject("pyproject.toml", table)

    def test_poetry_constraints(self):
        for spec, bad in (
            ('"1.60.0"', True),
            ('"^1.60"', True),
            ('"*"', True),
            ('"<2"', True),
            ('{ git = "https://example.invalid/grpc" }', True),
            ('"^1.83"', False),
            ('">=1.83,<2"', False),
            ('"~1.83.1"', False),
            ('"1.84.*"', False),
            ('">=1.83,<2 || 1.0"', True),  # `||` is "or": 1.0 is allowed
            ('">=1.83, <2 | 1.0"', True),
            ('{ version = ">=1.83,<2||1.0" }', True),
            ('"^1.83 || ^2.0"', False),
            ('">=1.60,>=1.83"', False),  # one clause at the floor is enough
            ('{ version = "^1.83", extras = ["protobuf"] }', False),
        ):
            for table in (
                "tool.poetry.dependencies",
                "tool.poetry.dev-dependencies",
                "tool.poetry.group.dev.dependencies",
            ):
                with self.subTest(spec=spec, table=table):
                    findings = self.check(
                        f"[{table}]\npython = '^3.12'\ngrpcio = {spec}\n"
                    )
                    self.assertEqual(len(findings), int(bad), findings)
                    if bad:
                        self.assertEqual(findings[0].line, 3)

    def test_poetry_finding_says_why(self):
        def message(spec):
            return self.check(f"[tool.poetry.dependencies]\ngrpcio = {spec}\n")[0].message

        self.assertIn("allows grpcio below", message('"1.60.0"'))
        self.assertIn("cannot read", message('"*"'))
        self.assertIn("cannot read", message('">=1.83 || <2"'))

    def test_poetry_finding_shows_the_spec_as_written(self):
        findings = self.check('[tool.poetry.dependencies]\ngrpcio = { git = "x" }\n')
        self.assertIn("{'git': 'x'}", findings[0].message)

    def test_other_poetry_packages_are_ignored(self):
        self.assertEqual(self.check("[tool.poetry.dependencies]\nhttpx = '*'\n"), [])


class RequirementsTxt(unittest.TestCase):
    def check(self, text):
        return c.check_requirements_txt("requirements.txt", text)

    def test_floors_met_and_options_skipped(self):
        text = (
            "# tools\n"
            "-e file:/unstract/sdk1[aws]\n"
            "-r requirements-other.txt\n"
            "-c constraints.txt\n"
            "--index-url https://example.invalid/simple\n"
            "httpx<0.29\n"
            "psycopg2-binary>=2.9.11  # PQ floor\n"
            "psycopg2_binary==2.9.13 \\\n"
            "    --hash=sha256:def\n"
            "grpcio==1.83.0 --hash=sha256:abc \\\n"
            "    --hash=sha256:abc\n"
            "\n"
        )
        self.assertEqual(self.check(text), [])

    def test_included_files_must_have_a_name_rule_2_reads(self):
        NAME = "name it requirements.txt"
        SHELL = "brace expansion, which this check does not read: write the path out."
        for line, text in (
            ("-r requirements/base.txt", NAME),
            ("--requirement=base.txt  # shared", NAME),
            ("-rbase.txt", NAME),
            ("-c pins.txt", NAME),
            ("--requirem base.txt", NAME),  # pip takes a unique prefix
            ("--cons=pins.txt", NAME),
            ("-r requirements-base.txt", None),
            ("-r requirements-base.txt  # grpcio==1.82", None),
            ("-r requirements-base.txt\t# grpcio==1.82", None),
            ("--constraint constraints.txt", None),
            ("-r $BASE", SHELL),  # a variable
            ("-r ${DIR}/requirements-base.txt", SHELL),  # split into words by pip
            ("-r https://h/x/requirements.txt", "a URL"),
            # pip ends a line at a `#` only after whitespace: it reads this file
            ("-r requirements.txt#x.in", "a `#`"),
            # uv ends the path at the `#`: it would read evil.txt
            ("-r evil.txt#x.requirements.txt", "a `#`"),
            ("-e .", None),
        ):
            with self.subTest(line=line):
                findings = self.check(line + "\n")
                self.assertEqual(len(findings), int(text is not None), findings)
                if text is not None:
                    self.assertIn("This file installs from", findings[0].message)
                    self.assertIn(text, findings[0].message)
        self.assertIn("cannot parse", self.check("-r 'x\n")[0].message)

    def test_option_line_findings_do_not_name_a_run(self):
        for line in ("--pre grpcio==1.0", "--pre grpcio==${V}", "--pre $(x)"):
            with self.subTest(line=line):
                findings = self.check(line + "\n")
                self.assertEqual(len(findings), 1, findings)
                self.assertNotIn("RUN", findings[0].message)

    def test_continued_requirement_is_joined(self):
        self.assertEqual(self.check("grpcio>=1.60, \\\n    >=1.83\n"), [])
        findings = self.check("-e file:/x\ngrpcio>=1.60, \\\n    <2\n")
        self.assertEqual([f.line for f in findings], [2])

    def test_blank_or_comment_line_ends_a_continued_requirement(self):
        # pip ends the line there, unlike Docker, so the next one stands alone.
        for gap in ("", "# note", "   "):
            with self.subTest(gap=gap):
                text = f"requests==2.32.0 \\\n{gap}\npsycopg2-binary==2.9.10\n"
                findings = self.check(text)
                self.assertEqual([f.line for f in findings], [3], findings)

    def test_floors_missed(self):
        text = "-e file:/x\npsycopg2-binary<2.9.10\ngrpcio  # no bound\n"
        findings = self.check(text)
        self.assertEqual([f.line for f in findings], [2, 3])
        self.assertIn("allows psycopg2-binary below 2.9.11", findings[0].message)

    def test_file_names(self):
        for name, matches in (
            ("requirements.txt", True),
            ("requirements-dev.txt", True),
            ("requirements.in", False),
            ("requirements.txt.orig", False),
            ("dev-requirements.txt", True),
            ("constraints.txt", True),
            ("build_constraints.txt", True),
            ("prod.requirements.txt", True),
            ("requirements.dev.txt", True),
            ("myrequirements.txt", False),
            ("requirements2.txt", True),
            ("requirementsdev.txt", True),
            ("constraints-2.txt", True),
            ("requirements_txt", False),
        ):
            with self.subTest(name=name):
                self.assertEqual(bool(c.REQUIREMENTS_NAME.search(name)), matches)


class RunInstalls(unittest.TestCase):
    def problems(self, run):
        return c.install_problems(run)

    def test_installs_below_a_floor_are_findings(self):
        for run in (
            "pip install grpcio==1.82.0",
            "pip3 install --no-cache-dir 'psycopg2-binary<2.9.11'",
            "uv pip install --system grpcio",
            "python -m pip install -U grpcio==1.80",
            "apt-get update && pip install grpcio==1.82",
            "(cd /x; python3.12 -m pip install grpcio==1.82)",
            "pip install grpcio@https://example.com/grpcio.whl",
            "/opt/venv/bin/pip install grpcio==1.82",
            "PIP_NO_CACHE_DIR=1 sudo pip3 install grpcio==1.82",
            "echo $(pip install grpcio==1.82)",
            "--mount=type=cache,target=/root/.cache pip install grpcio==1.82",
            "--mount=type=cache,target=/c --network=host uv pip install grpcio==1.82",
            "if true; then pip install grpcio==1.82; fi",
            "for x in a; do pip install grpcio==1.82; done",
            "env -i PIP_NO_CACHE_DIR=1 pip install grpcio==1.82",
            '["pip", "install", "grpcio==1.82"]',
            "pip install \"grpcio==1.82; python_version>'3.8'\"",
            "pip install grpcio>=1.83",  # unquoted: `>` is a redirect
            "pip install > /tmp/log grpcio==1.82",  # a redirect does not end it
            "pip --no-cache-dir install grpcio==1.82",
            "pip -q --cache-dir /c install grpcio==1.82",
            "python -I -m pip --no-cache-dir install grpcio==1.82",
            "python3 -mpip install grpcio==1.82",
            "python -W ignore -X utf8 -m pip install grpcio==1.82",
            "uv --no-cache pip install --system grpcio==1.82",
            '["sh", "-c", "pip install grpcio==1.82"]',
            "[ -f x ] && pip install grpcio==1.82",  # shell form, not exec form
            "if pip install grpcio==1.82; then :; fi",
            "while pip install grpcio==1.82; do :; done",
            "{ pip install grpcio==1.82; }",
            "time pip install grpcio==1.82",
            "nice -n 5 pip install grpcio==1.82",
            "command pip install grpcio==1.82",
            "! pip install grpcio==1.82",
            "sudo -u app pip install grpcio==1.82",
            "sudo -n pip install grpcio==1.82",  # -n takes no value for sudo
            "sudo -E -H pip install grpcio==1.82",
        ):
            with self.subTest(run=run):
                problems = self.problems(run)
                self.assertEqual(len(problems), 1, problems)
                self.assertTrue(problems[0].startswith("RUN installs a package"))

    def test_installs_at_or_above_a_floor_pass(self):
        for run in (
            "pip install grpcio==1.83.0 'psycopg2-binary>=2.9.11'",
            "pip install --upgrade pip setuptools",
            "pip install -e . && pip install ./wheels/grpcio-1.0.whl",
            "pip install $EXTRA_PACKAGES",
            "pip install --index-url https://mirror/simple 'grpcio>=1.83'",
            "pip download grpcio==1.0",
            "pip list | grep grpcio",
            "INSTALLER=pip install grpcio==1.0",
            "[ -f /etc/os-release ] || exit 1",  # not JSON: Docker runs shell form
            '["pip", 1]',  # not a list of strings: shell form too
            "pip freeze > /tmp/install.log",
            "apt-get install -y python3-pip && pip3 install 'grpcio>=1.83'",
            "pip uninstall -y grpcio",
            "pip install pip-tools",
            "if pip install 'grpcio>=1.83'; then :; fi",
            "pip --cache-dir=/c install 'grpcio>=1.83'",
            "pip install -- 'grpcio>=1.83'",  # `--` ends the options
            "env -u FOO pip install 'grpcio>=1.83'",
            "time -f %e pip install 'grpcio>=1.83'",
            "pip install 'grpcio>=1.83' > /tmp/log 2>&1",
            "pip install pip-tools && pip-sync requirements.txt",
            "sh -c'pip installer'",  # not the word `install`
            "sh -c'pip freeze-install'",
            # the fd number of a redirect is not an argument
            "uv pip sync requirements.txt 2>&1",
            "pip-sync requirements.txt 2>/dev/null | tail -5",
            "pip install 'grpcio>=1.83' 1>/dev/null",
            "pip install 'grpcio>=1.83' &>/dev/null",
            "uv pip sync requirements.txt > >(tee log)",  # a redirect's target
            "pip install grpcio==1.83>/dev/null",  # the 83 is not an fd
        ):
            with self.subTest(run=run):
                self.assertEqual(self.problems(run), [])

    def test_install_files_must_have_a_name_rule_2_reads(self):
        NAME = "name it requirements.txt"
        SHELL = "a substitution, variable or brace expansion"
        for run, text in (
            ("pip install -r requirements.txt", None),
            ("pip install -r docker/dev-requirements.txt", None),
            ("pip install --requirement=requirements/prod.txt", NAME),
            ("pip install -c constraints.txt 'grpcio>=1.83'", None),
            ("pip install -r reqs.txt", NAME),
            ("uv pip install --constraint pins.txt 'grpcio>=1.83'", NAME),
            ("pip install -r $REQS", SHELL),
            ("uv pip install --system -r pyproject.toml", None),
            ("opentelemetry-bootstrap -a requirements | uv pip install -r -", None),
            ("pip install -Ur deps.txt", NAME),
            ("pip install -qr deps.txt", NAME),
            ("pip install -rdeps.txt", NAME),
            ("pip install -qc pins.txt 'grpcio>=1.83'", NAME),
            ("pip install --requirem deps.in", NAME),
            ("pip install --constr=pins.txt", NAME),
            ("uv pip install --requirements deps.in", NAME),  # uv's spellings
            ("uv pip install --constraints=pins.txt 'grpcio>=1.83'", NAME),
            ("uv pip install -r requirements.txt --overrides overrides.txt", NAME),
            ("uv pip install -r requirements.txt --build-constraint bc.txt", NAME),
            ("uv pip install -r requirements.txt --override pins.txt", NAME),
            ("uv pip install -r requirements.txt --build-constraints bc.txt", NAME),
            ("uv pip install -r requirements.txt -bbc.txt", NAME),
            ("uv pip install -r requirements.txt -b bc.txt", NAME),
            ("pip install -r <(echo grpcio==1.82)", SHELL),  # a process substitution
            ("uv pip sync <(echo grpcio==1.82)", SHELL),
            ("pip install -r 2 >/dev/null", NAME),  # bash passes the file `2`
            ("pip install -r $(echo deps.txt)", SHELL),  # a command substitution
            ('pip install --requirement="$(ls requirements.txt)"', SHELL),
            ("pip install -r $REQS_FILE", SHELL),  # a variable
            ('pip install -r "`ls requirements.txt`"', SHELL),
            ('pip install -r "requirements-$(uname -m).txt"', SHELL),
            ('pip install -r "requirements-`uname -m`.txt"', SHELL),
            ('pip install -r "$(pwd)/requirements.txt"', None),  # the name is read
            ('pip install -r "$(pwd)/deps.lst"', NAME),
            ('pip install -c "`pwd`/pins.lst"', NAME),
            ('pip install -r "$(cat /app/reqlist)"', SHELL),  # a `/` inside
            ('pip install -r "$(echo dev-)requirements.txt"', SHELL),
            ('pip install -r "$(echo a)b/requirements.txt"', SHELL),
            ('pip install -r "/app/$(cat "/x/req list")"', SHELL),  # split by shlex
            ('pip install -r "$(pwd)/$(cat "/x/a b")"', SHELL),
            ('pip install -r "/app/$(cat "/x/requirements.txt x")"', SHELL),
            ('pip install -c "/app/$(cat "/x/a b")"', SHELL),
            ('pip install -r "$PWD/deps.lst"', SHELL),  # a variable directory
            ("pip install -r ${APP}/deps.lst", SHELL),
            ("pip install -r ${APP}/requirements.txt", SHELL),
            ('pip install -r "$(pwd)/$REQS"', SHELL),  # a variable name
            ('uv pip sync "$(ls /src/*.in)"', SHELL),
            ('pip install --requirement="$(find /src -name requirements.txt)"', SHELL),
            ('pip install -r "$(dirname $0)/x/requirements.txt"', SHELL),
            ('pip install -r "`pwd`/requirements.txt"', None),
            ("uv pip install --requirements requirements.txt", None),
            ("uv pip install -r requirements.txt --overrides constraints.txt", None),
            ("uv pip install --system -qr deps.txt", NAME),
            ("pip install -Ur requirements.txt", None),
            ("uv pip sync deps.in", NAME),
            ("uv pip sync requirements.txt", None),
            ("pip-sync deps.txt", NAME),
            ("pip-sync requirements.txt dev-requirements.txt", None),
            # only `$(pwd)/` or `pwd`/ may come before the path: a variable's value
            # is split into words by the shell (`D="x.in -r ."` adds a file)
            ("pip install -r $D/requirements.txt", SHELL),
            ("pip install -r $(pwd)/requirements.txt", "read when quoted"),
            ("pip install -r https://h/x/requirements.txt", "a URL"),
            ('pip install -r "/app/deps#1.requirements.txt"', "a `#`"),
            ("pip install -r ~/app/*-requirements.txt", None),  # a glob or `~`
            ("uv pip install -c http://h/constraints.txt 'grpcio>=1.83'", "a URL"),
            ("pip install -r $HOME/app/requirements.txt", SHELL),
            ("pip install -r $A/$B/requirements.txt", SHELL),
            ('pip install -r "/x/$(pwd)/requirements.txt"', SHELL),  # only first
            ('pip install -r "${X:-/a}/requirements.txt"', SHELL),
            ('pip install -r "`cat /x`/requirements.txt"', SHELL),
            ('pip install -r "$(pwd)/"', SHELL),
            ("pip install -r ${REQS:-/app/requirements.txt}", SHELL),
            ('pip install -r "/app/${X:-"/a/requirements.txt --pre"}"', SHELL),
            ('pip install -r "/app/`/bin/cat "/x/requirements.txt --pre"`"', SHELL),
            ('pip install -r "$(pwd)/$X.lst"', SHELL),
            ("pip install -r ${X}.in", SHELL),
            ("pip install -r $'deps.txt'", SHELL),  # ANSI-C quoting
            ("pip install -r /app/$'requirements.txt'", SHELL),
            ("pip install -r {deps,requirements}.txt", SHELL),  # brace expansion
        ):
            with self.subTest(run=run):
                problems = self.problems(run)
                self.assertEqual(len(problems), int(text is not None), problems)
                if text is not None:
                    self.assertIn(text, problems[0])

    def test_an_install_it_cannot_read_is_refused(self):
        for run in (
            "echo pip install grpcio==1.83",
            "xargs pip install < pins",
            "uv run pip install grpcio==1.83",
            "echo `pip install grpcio==1.83`",
            "sh -c 'pip install grpcio==1.83'",
            "echo uv pip sync requirements.txt",
            "pip --unknown-option value install grpcio==1.83",
            # a readable install next to an unreadable one does not hide it
            'pip-sync requirements.txt && sh -c "pip install grpcio==1.83"',
            "python -mpip install grpcio==1.90; xargs pip install < pkgs",
            "p'i'p install 'grpcio>=1.83' && bash -c 'pip install grpcio==1.83'",
            '["bash", "-ec", "pip install grpcio==1.83"]',
            'sh -c "pip install grpcio==1.83"; echo done',  # not reset by a later one
            # a quoted script glued to its option
            "sh -c'pip install grpcio==1.83'",
            'env --split-string="pip install grpcio==1.83"',
            "su -c'pip install grpcio==1.83' app",
            '["sh", "-c", "env --split-string=\'pip install grpcio==1.83\'"]',
            'sh <<< "pip install grpcio==1.83"',  # a here-string
            'env -S "pip install grpcio==1.83" pip install requests',
            # forms the reader accepts, where it cannot read them
            "timeout 600 python -mpip install grpcio==1.83",
            "sh -c 'python -mpip install grpcio==1.83'",
            "timeout 600 pip-sync requirements.txt",
            "sh -c 'pip-sync requirements.txt'",
        ):
            with self.subTest(run=run):
                problems = self.problems(run)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("in a form this check cannot read", problems[0])

    def test_unreadable_install_arguments_are_refused(self):
        for run, text in (
            ("pip install $(cat /tmp/extra) 'grpcio>=1.83'", "command substitution"),
            ('pip install "$(cat x)"', "command substitution"),
            ("pip install grpcio==${GRPC_VERSION}", "comes from a variable"),
            ("pip install 'psycopg2-binary>=$V'", "comes from a variable"),
            ("pip install `cat /tmp/pins`", "command substitution"),
        ):
            with self.subTest(run=run):
                problems = self.problems(run)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn(text, problems[0])

    def test_a_substitution_does_not_hide_the_rest_of_the_install(self):
        for run in (
            "pip install $(cat /tmp/extra) grpcio==1.82",
            "pip install -t $(pwd)/lib grpcio==1.82",
            "pip install --index-url $(cat /run/secrets/url) grpcio==1.82",
            "pip --cache-dir $(mktemp -d) install grpcio==1.82",
            "pip install -r $(ls requirements*.txt) grpcio==1.82",
            "echo $(echo $(pip install grpcio==1.82))",  # nested
            "(cd /src && pip install grpcio==1.82)",  # a subshell
            "pip install -t $(cd /x && (pwd))/lib grpcio==1.82",  # one inside $(...)
            "cat <(pip install grpcio==1.82)",  # a process substitution
            "echo x > >(pip install grpcio==1.82)",
            "pip install -c <(echo x) grpcio==1.82",
            # a redirect between arguments does not end the command
            "pip install -q 2>&1 grpcio==1.82",
            "pip install >&2 grpcio==1.82",
            "pip install --no-cache-dir &>/dev/null grpcio==1.82 | tee log",
            # a spaced number is an argument, not an fd: it stays the value
            "pip install -t 2 &>/dev/null grpcio==1.82",
            "pip install --python-version 3 >/dev/null grpcio==1.82",
            "pip install -i 2 >&2 grpcio==1.82",
            # a quoted lone operator reads as a redirect; it ends at the command
            'echo ">" && pip install grpcio==1.82',
            'echo "<"; pip install grpcio==1.82',
            "printf '%s\\n' '>' | pip install grpcio==1.82",
        ):
            with self.subTest(run=run):
                problems = self.problems(run)
                self.assertTrue(
                    any("allows grpcio below 1.83" in p for p in problems), problems
                )

    def test_a_file_option_with_no_file_is_refused(self):
        for run in ("pip install -r", "pip install -r 2>/dev/null"):
            with self.subTest(run=run):
                problems = self.problems(run)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("gives -r no file", problems[0])

    def test_an_unsplittable_run_is_refused_only_if_it_installs(self):
        self.assertIn("cannot split", self.problems("pip install 'grpcio")[0])
        self.assertEqual(self.problems("echo 'unbalanced"), [])

    def test_a_value_option_does_not_eat_a_package(self):
        self.assertEqual(
            len(self.problems("pip install --target /opt/x grpcio==1.82")), 1
        )
        self.assertEqual(
            self.problems("pip install --target /opt/x --no-deps grpcio==1.83"), []
        )

    def test_dockerfile_run_lines_are_checked(self):
        findings = c.check_dockerfile(
            "Dockerfile",
            "FROM python:3.12-slim-trixie\n"
            "RUN uv sync --frozen\n"
            "RUN pip install \\\n    grpcio==1.82.0\n",
        )
        self.assertEqual([f.line for f in findings], [3])
        findings = c.check_dockerfile(
            "Dockerfile",
            "FROM python:3.12-slim-trixie\n"
            "RUN --mount=type=cache,target=/root/.cache pip install grpcio==1.82\n",
        )
        self.assertEqual([f.line for f in findings], [2])


class Floors(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(
            c.parse_floors("grpcio=1.90, Psycopg2_Binary = 2.9.12\n# note\nfoo=1"),
            {
                "grpcio": ("1.90", "floor set by the caller"),
                "psycopg2-binary": ("2.9.12", "floor set by the caller"),
                "foo": ("1", "floor set by the caller"),
            },
        )
        self.assertEqual(c.parse_floors(""), {})

    def test_a_default_floor_can_be_raised_not_lowered(self):
        self.assertEqual(c.parse_floors("grpcio=1.83")["grpcio"][0], "1.83")
        with self.assertRaisesRegex(c.CheckError, "below the built-in floor"):
            c.parse_floors("grpcio=1.82")

    def test_bad_entries_are_errors(self):
        for text in (
            "grpcio",
            "grpcio>=1.83",
            "=1.0",
            "grpcio=",
            "grpcio=abc",
            "a b=1",
            "grpcio=1.90junk",
        ):
            with self.subTest(text=text), self.assertRaises(c.CheckError):
                c.parse_floors(text)

    def test_main_applies_floors_and_refuses_bad_ones(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "requirements.txt").write_text("cryptography>=43\n")
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            with mock.patch.dict(c.FLOORS):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    self.assertEqual(c.main(["--root", str(root)]), 0)
                    self.assertEqual(
                        c.main(["--root", str(root), "--floors", "cryptography=44"]), 1
                    )
                    self.assertEqual(
                        c.main(["--root", str(root), "--floors", "cryptography"]), 2
                    )
                self.assertIn("allows cryptography below 44", out.getvalue())
                self.assertIn("is not NAME=VERSION", out.getvalue())


class Annotations(unittest.TestCase):
    def test_message_and_path_are_escaped(self):
        finding = c.Finding("a,b:c.Dockerfile", 3, "100%: bad,\nnext\rline")
        self.assertEqual(
            finding.annotation(),
            "::error file=a%2Cb%3Ac.Dockerfile,line=3::100%25: bad,%0Anext%0Dline",
        )


class Tree(unittest.TestCase):
    def test_not_a_git_tree_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "Dockerfile").write_text("FROM python:3.12-slim\n")
            with self.assertRaises(c.CheckError):
                c.check_tree(Path(tmp))
            self.assertEqual(c.main(["--root", tmp]), 2)

    def test_git_missing_is_an_error(self):
        with mock.patch.object(c.subprocess, "run", side_effect=OSError("no git")):
            with self.assertRaisesRegex(c.CheckError, "cannot run git"):
                c.tracked_files(Path("."))

    def test_dangling_symlink_is_a_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text("[project]\nname='x'\n")
            (root / "Dockerfile").symlink_to("missing")
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            findings, checked = c.check_tree(root)
            self.assertEqual([f.path for f in findings], ["Dockerfile"])
            self.assertIn("does not resolve", findings[0].message)
            self.assertEqual(checked, 1)

    def test_nothing_to_check_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("x\n")
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            self.assertEqual(c.check_tree(root), ([], 0))
            self.assertEqual(c.main(["--root", str(root)]), 2)

    def test_unreadable_file_is_a_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Dockerfile").write_bytes(b"FROM \xff\n")
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            findings, _ = c.check_tree(root)
            self.assertEqual(len(findings), 1)
            self.assertIn("cannot read", findings[0].message)

    def test_paths_are_named_from_the_repository_top(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "svc").mkdir()
            (root / "svc" / "Dockerfile").write_text("FROM python:3.12-slim\n")
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            findings, _ = c.check_tree(root / "svc")
            self.assertEqual([f.path for f in findings], ["svc/Dockerfile"])

    def test_check_tree_and_main(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docker").mkdir()
            (root / "docker" / "app.Dockerfile").write_text(
                "FROM python:3.12-slim-trixie\n"
            )
            (root / "uv.lock").write_text(LOCK.format(grpc="1.83.0", pg="2.9.13"))
            (root / "pyproject.toml").write_text(
                "[project]\nname='x'\ndependencies=['grpcio>=1.83']\n"
            )
            (root / "tool").mkdir()
            (root / "tool" / "requirements.txt").write_text("-e file:/sdk\n")
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "add", "."], check=True)
            self.assertEqual(c.check_tree(root), ([], 4))
            self.assertEqual(c.main(["--root", str(root)]), 0)

            (root / "docker" / "app.Dockerfile").write_text("FROM python:3.12.9-slim\n")
            (root / "untracked.Dockerfile").write_text("FROM python:3.11\n")
            (root / "uv.lock").unlink()  # tracked but missing: a finding
            (root / "tool" / "requirements.txt").write_text("psycopg2-binary<2.9.10\n")
            findings, checked = c.check_tree(root)
            self.assertEqual(
                [f.path for f in findings],
                ["docker/app.Dockerfile", "tool/requirements.txt", "uv.lock"],
            )
            self.assertIn("missing from the work tree", findings[2].message)
            self.assertEqual(checked, 3)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(c.main(["--root", str(root)]), 1)
            self.assertIn("::error file=docker/app.Dockerfile,line=1::", out.getvalue())


if __name__ == "__main__":
    unittest.main()
