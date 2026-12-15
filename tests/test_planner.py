"""Tests for stride_gpt.agent.planner — JSON extraction and retry logic."""

from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from stride_gpt.agent import planner
from stride_gpt.agent.planner import (
    ENTRIES_CUT_MARKER,
    MAX_OVERVIEW_LINES,
    OVERVIEW_TRUNCATED_MARKER,
    _build_plan,
    _directory_overview,
    _discover_key_files,
    _diverse_key_files,
    create_plan,
)
from stride_gpt.agent.tools import MAX_DIR_ENTRIES
from stride_gpt.core.schemas import LLMResponse

# ---------------------------------------------------------------------------
# _build_plan
# ---------------------------------------------------------------------------


class TestBuildPlan:
    def test_well_formed(self):
        data = {
            "overall_description": "Test app",
            "subsystems": [
                {"name": "Auth", "description": "auth", "key_files": ["a.py"], "focus_areas": ["Spoofing"]},
                {"name": "API", "description": "api", "key_files": ["b.py"]},
            ],
        }
        plan = _build_plan(data, "/tmp/test")
        assert plan.target_path == "/tmp/test"
        assert plan.overall_description == "Test app"
        assert len(plan.subsystems) == 2
        assert plan.subsystems[0].focus_areas == ["Spoofing"]

    def test_falls_back_when_no_subsystems(self):
        plan = _build_plan({"subsystems": []}, "/tmp/test")
        assert len(plan.subsystems) == 1
        assert plan.subsystems[0].name == "Full Codebase"

    def test_skips_non_dict_subsystems(self):
        data = {"subsystems": [{"name": "Real"}, "garbage", None]}
        plan = _build_plan(data, "/tmp/test")
        assert len(plan.subsystems) == 1
        assert plan.subsystems[0].name == "Real"

    def test_app_type_defaults_to_web(self):
        plan = _build_plan({"subsystems": [{"name": "A"}]}, "/tmp/test")
        assert plan.detected_app_type == "web"

    def test_app_type_passes_through_canonical_values(self):
        for value in ("web", "genai", "agentic"):
            plan = _build_plan(
                {"detected_app_type": value, "subsystems": [{"name": "A"}]},
                "/tmp/test",
            )
            assert plan.detected_app_type == value

    def test_app_type_coerces_legacy_labels(self):
        plan = _build_plan(
            {"detected_app_type": "Agentic AI application",
             "subsystems": [{"name": "A"}]},
            "/tmp/test",
        )
        assert plan.detected_app_type == "agentic"

    def test_app_type_falls_back_when_unknown(self):
        plan = _build_plan(
            {"detected_app_type": "Quantum mainframe",
             "subsystems": [{"name": "A"}]},
            "/tmp/test",
        )
        assert plan.detected_app_type == "web"

    def test_null_subsystem_fields_get_the_fallbacks(self):
        data = {"subsystems": [
            {"name": None, "description": None, "key_files": None, "focus_areas": None},
        ]}
        sub = _build_plan(data, "/tmp/test").subsystems[0]
        assert sub.name == "Unnamed"
        assert sub.description == ""
        assert sub.key_files == []
        assert sub.focus_areas == []

    def test_a_bare_string_list_field_becomes_one_entry(self):
        data = {"subsystems": [
            {"name": "Auth", "key_files": "auth.py", "focus_areas": "Session fixation"},
        ]}
        sub = _build_plan(data, "/tmp/test").subsystems[0]
        assert sub.key_files == ["auth.py"]
        assert sub.focus_areas == ["Session fixation"]

    def test_non_string_list_entries_are_dropped(self):
        data = {"subsystems": [
            {"name": "Auth", "key_files": [{"path": "auth.py"}, "login.py"], "focus_areas": [1, None]},
        ]}
        sub = _build_plan(data, "/tmp/test").subsystems[0]
        assert sub.key_files == ["login.py"]
        assert sub.focus_areas == []

    def test_null_subsystems_falls_back_to_full_codebase(self):
        plan = _build_plan({"subsystems": None}, "/tmp/test")
        assert [s.name for s in plan.subsystems] == ["Full Codebase"]

    @pytest.mark.parametrize("data", [{"overall_description": None}, {}])
    def test_null_or_missing_description_is_empty(self, data):
        plan = _build_plan({**data, "subsystems": [{"name": "A"}]}, "/tmp/test")
        assert plan.overall_description == ""

# ---------------------------------------------------------------------------
# key-file discovery — truncation marker filtering (#180)
# ---------------------------------------------------------------------------


class TestKeyFileDiscovery:
    """Discovery must see every matching file, not the first 50 per pattern.

    It used search_files, which stops at MAX_SEARCH_RESULTS per pattern in
    walk order. On OWASP Juice Shop the first 50 ``*.ts`` matches were all
    frontend files, so the planner never saw the 61 backend route modules.
    """

    @patch("stride_gpt.agent.planner.call_llm")
    def test_files_past_the_search_cap_reach_the_prompt(self, mock_call_llm, llm_config, tmp_path):
        from stride_gpt.agent.tools import MAX_SEARCH_RESULTS

        mock_call_llm.return_value = LLMResponse(
            content=json.dumps({
                "overall_description": "Test",
                "subsystems": [{"name": "App", "description": "Main", "key_files": ["server.ts"]}],
            }),
        )
        for name in ("frontend", "routes"):
            (tmp_path / name).mkdir()
            for i in range(MAX_SEARCH_RESULTS):
                (tmp_path / name / f"m{i:03d}.ts").write_text("x\n")
        (tmp_path / "node_modules").mkdir()
        (tmp_path / "node_modules" / "dep.ts").write_text("x\n")

        create_plan(llm_config, tmp_path)

        prompt = mock_call_llm.call_args[0][1][1]["content"]
        assert f"## Key Files Found ({2 * MAX_SEARCH_RESULTS} files)" in prompt
        assert "frontend/m000.ts" in prompt
        assert "routes/m000.ts" in prompt
        assert "truncated" not in prompt

    def test_excludes_sensitive_files_and_unsafe_symlinks(self, tmp_path, tmp_path_factory):
        """Planner key-file discovery must skip live secret files and symlinks
        to sensitive/out-of-sandbox targets, while keeping safe env templates."""
        outside = tmp_path_factory.mktemp("outside") / "secret.py"
        outside.write_text("SECRET = 'nope'\n")

        (tmp_path / "app.py").write_text("print('hi')\n")
        (tmp_path / "config.json").write_text("{}\n")
        for name in (".env.example", ".env.sample", ".env.template"):
            (tmp_path / name).write_text("API_KEY=changeme\n")
        for name in (
            ".env",
            ".env.local",
            ".env.production",
            "server.key",
            "cert.pem",
            "id_rsa",
            ".npmrc",
            ".netrc",
        ):
            (tmp_path / name).write_text("LIVE_SECRET=hunter2\n")
        (tmp_path / "sub").mkdir()
        (tmp_path / "sub" / ".ENV").write_text("LIVE_SECRET=hunter2\n")
        (tmp_path / "env_alias.json").symlink_to(tmp_path / ".env")
        (tmp_path / "template_link.env").symlink_to(tmp_path / ".env")
        (tmp_path / "outside_link.py").symlink_to(outside)

        discovered = set(_discover_key_files(tmp_path))

        assert {"app.py", "config.json", ".env.example", ".env.sample", ".env.template"} == discovered

        # Directory overview should also omit sensitive files.
        overview_lines = set(_directory_overview(tmp_path).splitlines())
        for name in (".env", ".env.local", ".env.production", "server.key", "cert.pem", "id_rsa", ".npmrc", ".netrc"):
            assert name not in overview_lines
        for name in (".env.example", ".env.sample", ".env.template"):
            assert name in overview_lines


# ---------------------------------------------------------------------------
# create_plan retry behavior
# ---------------------------------------------------------------------------


class TestCreatePlanRetry:
    @patch("stride_gpt.agent.planner.call_llm")
    def test_succeeds_on_first_try(self, mock_call_llm, llm_config, sandbox_dir):
        mock_call_llm.return_value = LLMResponse(
            content=json.dumps({
                "overall_description": "Test",
                "subsystems": [{"name": "App", "description": "Main", "key_files": ["app.py"]}],
            }),
            thinking=None, reasoning=None, model="test",
        )
        plan = create_plan(llm_config, sandbox_dir)
        assert plan.subsystems[0].name == "App"
        assert mock_call_llm.call_count == 1

    @patch("stride_gpt.agent.planner.call_llm")
    def test_retries_on_bad_json(self, mock_call_llm, llm_config, sandbox_dir):
        bad = LLMResponse(content="I cannot answer", thinking=None, reasoning=None, model="t")
        good = LLMResponse(
            content=json.dumps({
                "overall_description": "Test",
                "subsystems": [{"name": "Recovered", "description": "ok"}],
            }),
            thinking=None, reasoning=None, model="t",
        )
        mock_call_llm.side_effect = [bad, good]
        plan = create_plan(llm_config, sandbox_dir)
        assert plan.subsystems[0].name == "Recovered"
        assert mock_call_llm.call_count == 2

    @patch("stride_gpt.agent.planner.call_llm")
    def test_falls_back_after_two_failures(self, mock_call_llm, llm_config, sandbox_dir):
        bad = LLMResponse(content="not json", thinking=None, reasoning=None, model="t")
        mock_call_llm.side_effect = [bad, bad]
        plan = create_plan(llm_config, sandbox_dir)
        assert plan.subsystems[0].name == "Full Codebase"
        assert "not json" in plan.overall_description
        assert mock_call_llm.call_count == 2


# ---------------------------------------------------------------------------
# _diverse_key_files
# ---------------------------------------------------------------------------


class TestDiverseKeyFiles:
    def test_list_under_limit_is_unchanged(self):
        files = ["a/one.py", "b/two.py"]
        assert _diverse_key_files(files, 200) == files

    def test_round_robins_across_directories(self):
        early = [f"aaa/f{i:03d}.py" for i in range(200)]
        late = [f"zzz/f{i:03d}.py" for i in range(10)]
        sample = _diverse_key_files(early + late, 200)
        assert len(sample) == 200
        assert set(late).issubset(sample)

    def test_round_robins_when_directory_count_exceeds_the_limit(self):
        # PR #178 review: 250 nested leaf directories under one subsystem
        # must not starve a sibling subsystem of every file, the same
        # failure as #175 moved from file granularity to directory
        # granularity.
        web = [f"services/web/src/mod{i:03d}/index.js" for i in range(250)]
        workshop = [f"services/workshop/f{i:03d}.py" for i in range(56)]
        sample = _diverse_key_files(web + workshop, 200)
        web_count = sum(1 for f in sample if f.startswith("services/web/"))
        workshop_count = sum(1 for f in sample if f.startswith("services/workshop/"))
        assert len(sample) == 200
        assert web_count == 144
        assert workshop_count == 56

    def test_round_robins_when_the_subsystem_boundary_is_one_level_up(self):
        # PR #178 review, second round: grouping by a fixed depth just
        # relocates the #178 failure to whatever depth the real subsystem
        # boundary is not at. 250 directories nested one level under `web/`
        # must not starve a sibling `workshop/` directory that never nests
        # at all, pinning the fix at depth 1 as well as depth 2.
        web = [f"web/pkg{i:03d}/index.js" for i in range(250)]
        workshop = [f"workshop/f{i:03d}.py" for i in range(56)]
        sample = _diverse_key_files(web + workshop, 200)
        web_count = sum(1 for f in sample if f.startswith("web/"))
        workshop_count = sum(1 for f in sample if f.startswith("workshop/"))
        assert len(sample) == 200
        assert web_count == 144
        assert workshop_count == 56

    def test_round_robins_root_level_files_against_a_nested_tree(self):
        web = [f"a{i:03d}.py" for i in range(100)]
        workshop = [f"nested/deep/tree/b{i:03d}.py" for i in range(100)]
        sample = _diverse_key_files(web + workshop, 200)
        assert len(sample) == 200
        assert sum(1 for f in sample if "/" not in f) == 100
        assert sum(1 for f in sample if f.startswith("nested/")) == 100


# ---------------------------------------------------------------------------
# create_plan key-file coverage (issue #175)
# ---------------------------------------------------------------------------


class TestCreatePlanKeyFileCoverage:
    @patch("stride_gpt.agent.planner.call_llm")
    def test_late_sorting_directory_reaches_the_prompt(self, mock_call_llm, llm_config, tmp_path):
        mock_call_llm.return_value = LLMResponse(
            content=json.dumps({
                "overall_description": "Test",
                "subsystems": [{"name": "App", "description": "Main", "key_files": ["app.py"]}],
            }),
            thinking=None, reasoning=None, model="test",
        )
        extensions = [".py", ".js", ".ts", ".go", ".rs"]
        (tmp_path / "service_early").mkdir()
        for ext in extensions:
            for i in range(40):
                (tmp_path / "service_early" / f"f{i:03d}{ext}").write_text("x\n")
        (tmp_path / "service_late").mkdir()
        for ext in extensions:
            for i in range(2):
                (tmp_path / "service_late" / f"f{i:03d}{ext}").write_text("x\n")

        create_plan(llm_config, tmp_path)

        prompt = mock_call_llm.call_args[0][1][1]["content"]
        assert "service_late/f000.py" in prompt


# ---------------------------------------------------------------------------
# create_plan directory overview (issue #175)
# ---------------------------------------------------------------------------


class TestCreatePlanDirectoryOverview:
    @patch("stride_gpt.agent.planner.call_llm")
    def test_lists_children_of_top_level_directories(self, mock_call_llm, llm_config, tmp_path):
        mock_call_llm.return_value = LLMResponse(
            content=json.dumps({"overall_description": "Test", "subsystems": [{"name": "App"}]}),
        )
        for name in ("a", "b"):
            (tmp_path / "services" / name / "deeper").mkdir(parents=True)
        (tmp_path / "services" / "node_modules").mkdir()
        (tmp_path / "node_modules").mkdir()
        (tmp_path / "README.md").write_text("x\n")

        create_plan(llm_config, tmp_path)

        prompt = mock_call_llm.call_args[0][1][1]["content"]
        listing = prompt.split("## Directory Structure\n", 1)[1].split("\n\n", 1)[0]
        assert listing.splitlines() == ["README.md", "services/", "  a/", "  b/"]



class TestDirectoryOverviewTotalCap:
    """_directory_overview caps its total line count (issues #327, #366)."""

    CUT = f"  {ENTRIES_CUT_MARKER}"

    @staticmethod
    def _make_tree(root, dirs, files_per_dir):
        for d in range(dirs):
            sub = root / f"d{d:03d}"
            sub.mkdir()
            for f in range(files_per_dir):
                (sub / f"f{f:03d}.py").write_text("")

    def test_cap_leaves_room_for_whole_top_level(self):
        # Top level: up to MAX_DIR_ENTRIES entries plus list_directory's own
        # truncation line. Then one child and one cut marker under each of
        # up to MAX_DIR_ENTRIES directories, and the closing marker.
        assert MAX_OVERVIEW_LINES >= (MAX_DIR_ENTRIES + 1) + 2 * MAX_DIR_ENTRIES + 1

    def test_tree_under_cap_is_unchanged(self, tmp_path):
        self._make_tree(tmp_path, dirs=3, files_per_dir=2)
        (tmp_path / "README.md").write_text("x\n")

        assert _directory_overview(tmp_path).splitlines() == [
            "README.md",
            "d000/", "  f000.py", "  f001.py",
            "d001/", "  f000.py", "  f001.py",
            "d002/", "  f000.py", "  f001.py",
        ]

    def test_tree_over_cap_is_truncated_with_marker(self, tmp_path):
        dirs, files_per_dir = 8, 150  # 8 + 8 * 150 lines uncapped
        assert dirs + dirs * files_per_dir > MAX_OVERVIEW_LINES
        self._make_tree(tmp_path, dirs=dirs, files_per_dir=files_per_dir)

        lines = _directory_overview(tmp_path).splitlines()

        assert len(lines) == MAX_OVERVIEW_LINES
        assert lines[-1] == OVERVIEW_TRUNCATED_MARKER
        # Every top-level directory is still listed.
        assert [line for line in lines if not line.startswith(" ")][:-1] == [
            f"d{d:03d}/" for d in range(dirs)
        ]
        # Each directory keeps its first children in order.
        assert lines[:3] == ["d000/", "  f000.py", "  f001.py"]

    @staticmethod
    def _children_by_dir(lines):
        children: dict[str, list[str]] = {}
        current = None
        for line in lines:
            if line.startswith("  "):
                children[current].append(line)
            else:
                current = line
                children[current] = []
        return children

    def test_late_sorting_directory_keeps_children(self, tmp_path):
        # Issue #366: these sort before services/ and used to take the whole
        # second-level budget, leaving services/ bare.
        large = ("assets", "config", "docs", "examples", "lib", "scripts")
        for name in large:
            (tmp_path / name).mkdir()
            for f in range(190):
                (tmp_path / name / f"f{f:03d}.md").write_text("")
        (tmp_path / "services").mkdir()
        (tmp_path / "services" / "web").mkdir()
        (tmp_path / "services" / "worker").mkdir()

        lines = _directory_overview(tmp_path).splitlines()

        assert len(lines) == MAX_OVERVIEW_LINES
        assert lines[-1] == OVERVIEW_TRUNCATED_MARKER
        children = self._children_by_dir(lines[:-1])
        assert children["services/"] == ["  web/", "  worker/"]
        # The large directories share the rest and each shows it was cut.
        for name in (f"{d}/" for d in large):
            assert children[name][0] == "  f000.md"
            assert children[name][-1] == self.CUT

    def test_budget_is_shared_across_many_directories(self, tmp_path):
        dirs, files_per_dir = 150, 10  # 150 + 150 * 10 lines uncapped
        self._make_tree(tmp_path, dirs=dirs, files_per_dir=files_per_dir)

        lines = _directory_overview(tmp_path).splitlines()

        assert len(lines) == MAX_OVERVIEW_LINES
        children = self._children_by_dir(lines[:-1])
        assert list(children) == [f"d{d:03d}/" for d in range(dirs)]
        for name, kept in children.items():
            # At least one child, then the marker for the ones that were cut.
            assert kept[0] == "  f000.py", name
            assert kept[-1] == self.CUT, name
            assert self.CUT not in kept[:-1], name

    def test_directory_that_fits_is_not_marked(self, tmp_path):
        self._make_tree(tmp_path, dirs=8, files_per_dir=150)
        (tmp_path / "zzz").mkdir()
        (tmp_path / "zzz" / "only.py").write_text("")

        children = self._children_by_dir(_directory_overview(tmp_path).splitlines()[:-1])

        assert children["zzz/"] == ["  only.py"]

    def test_directory_over_entry_cap_gets_one_marker(self, tmp_path):
        # list_directory cuts each directory at MAX_DIR_ENTRIES and adds its
        # own marker line. When the total cap cuts further, that line goes
        # with the other cut children, so only one marker is shown.
        self._make_tree(tmp_path, dirs=6, files_per_dir=MAX_DIR_ENTRIES + 50)

        children = self._children_by_dir(_directory_overview(tmp_path).splitlines()[:-1])

        assert len(children) == 6
        for name, kept in children.items():
            assert kept[0] == "  f000.py", name
            assert kept[-1] == self.CUT, name
            assert kept.count(self.CUT) == 1, name

    def test_top_level_kept_when_it_nearly_fills_the_cap(self, tmp_path, monkeypatch):
        monkeypatch.setattr(planner, "MAX_OVERVIEW_LINES", 12)
        self._make_tree(tmp_path, dirs=10, files_per_dir=3)

        lines = _directory_overview(tmp_path).splitlines()

        assert len(lines) == 12
        # The single second-level line marks d000 as cut rather than showing
        # one child that would make it look complete.
        assert lines[:2] == ["d000/", self.CUT]
        assert [line for line in lines if not line.startswith(" ")] == [
            *(f"d{d:03d}/" for d in range(10)),
            OVERVIEW_TRUNCATED_MARKER,
        ]

class TestCreatePlanKeyFileCounts:
    @patch("stride_gpt.agent.planner.call_llm")
    def test_counts_recorded_when_truncated(self, mock_call_llm, llm_config, tmp_path):
        from stride_gpt.agent.planner import KEY_FILE_SAMPLE_LIMIT

        mock_call_llm.return_value = LLMResponse(
            content=json.dumps({"overall_description": "Test", "subsystems": [{"name": "App"}]}),
        )
        for i in range(KEY_FILE_SAMPLE_LIMIT + 10):
            (tmp_path / f"f{i:03d}.py").write_text("x\n")

        plan = create_plan(llm_config, tmp_path)

        assert plan.key_files_found == KEY_FILE_SAMPLE_LIMIT + 10
        assert plan.key_files_shown == KEY_FILE_SAMPLE_LIMIT

    @patch("stride_gpt.agent.planner.call_llm")
    def test_counts_recorded_on_unparseable_plan(self, mock_call_llm, llm_config, tmp_path):
        mock_call_llm.return_value = LLMResponse(content="not json")
        (tmp_path / "app.py").write_text("x\n")

        plan = create_plan(llm_config, tmp_path)

        assert plan.subsystems[0].name == "Full Codebase"
        assert (plan.key_files_found, plan.key_files_shown) == (1, 1)
