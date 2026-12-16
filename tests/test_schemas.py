"""Tests for stride_gpt.core.schemas — TokenUsage accounting."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from stride_gpt.core.schemas import LLMConfig, LLMResponse, SubsystemFinding, TokenUsage


class TestTokenUsage:
    def test_unavailable_by_default(self):
        usage = TokenUsage()
        assert usage.available is False
        assert usage.total_tokens is None

    def test_record_folds_in_a_response(self):
        usage = TokenUsage()
        usage.record(LLMResponse(content="", prompt_tokens=100, completion_tokens=50))
        assert usage.available is True
        assert usage.prompt_tokens == 100
        assert usage.completion_tokens == 50
        assert usage.total_tokens == 150

    def test_record_accumulates_across_calls(self):
        usage = TokenUsage()
        usage.record(LLMResponse(content="", prompt_tokens=100, completion_tokens=50))
        usage.record(LLMResponse(content="", prompt_tokens=10, completion_tokens=5))
        assert usage.prompt_tokens == 110
        assert usage.completion_tokens == 55
        assert usage.total_tokens == 165

    def test_record_ignores_a_response_with_no_usage(self):
        """A response that reported nothing must not flip ``available`` on,
        or coerce the running total's None into a real number."""
        usage = TokenUsage()
        usage.record(LLMResponse(content=""))
        assert usage.available is False
        assert usage.prompt_tokens is None
        assert usage.completion_tokens is None

    def test_record_after_unavailable_response_still_works(self):
        usage = TokenUsage()
        usage.record(LLMResponse(content=""))
        usage.record(LLMResponse(content="", prompt_tokens=20, completion_tokens=10))
        assert usage.available is True
        assert usage.total_tokens == 30

    def test_merge_folds_another_aggregate_in(self):
        a = TokenUsage(prompt_tokens=100, completion_tokens=50)
        b = TokenUsage(prompt_tokens=10, completion_tokens=5)
        a.merge(b)
        assert a.prompt_tokens == 110
        assert a.completion_tokens == 55

    def test_merge_of_unavailable_is_a_noop(self):
        a = TokenUsage(prompt_tokens=100, completion_tokens=50)
        a.merge(TokenUsage())
        assert a.prompt_tokens == 100
        assert a.completion_tokens == 50

    def test_merge_into_unavailable_becomes_available(self):
        a = TokenUsage()
        a.merge(TokenUsage(prompt_tokens=5, completion_tokens=5))
        assert a.available is True
        assert a.total_tokens == 10

    def test_cache_split_stays_none_when_never_reported(self):
        usage = TokenUsage()
        usage.record(LLMResponse(content="", prompt_tokens=100, completion_tokens=50))
        usage.merge(TokenUsage(prompt_tokens=10, completion_tokens=5))
        assert usage.cached_prompt_tokens is None
        assert usage.uncached_prompt_tokens is None

    def test_record_and_merge_accumulate_the_cache_split(self):
        usage = TokenUsage()
        usage.record(LLMResponse(
            content="", prompt_tokens=100, completion_tokens=5,
            cached_prompt_tokens=90, uncached_prompt_tokens=10,
        ))
        usage.merge(TokenUsage(
            prompt_tokens=50, completion_tokens=5,
            cached_prompt_tokens=0, uncached_prompt_tokens=50,
        ))
        assert usage.cached_prompt_tokens == 90
        assert usage.uncached_prompt_tokens == 60
        assert usage.cached_prompt_tokens + usage.uncached_prompt_tokens == usage.prompt_tokens

    def test_a_call_without_a_cache_split_leaves_the_split_alone(self):
        usage = TokenUsage()
        usage.record(LLMResponse(
            content="", prompt_tokens=100, completion_tokens=5,
            cached_prompt_tokens=90, uncached_prompt_tokens=10,
        ))
        usage.record(LLMResponse(content="", prompt_tokens=20, completion_tokens=5))
        assert usage.prompt_tokens == 120
        assert (usage.cached_prompt_tokens, usage.uncached_prompt_tokens) == (90, 10)

    def test_model_dump_round_trips(self):
        usage = TokenUsage(
            prompt_tokens=42, completion_tokens=8,
            cached_prompt_tokens=40, uncached_prompt_tokens=2,
        )
        dumped = usage.model_dump()
        assert TokenUsage(**dumped) == usage


class TestSubsystemFindingTokenUsage:
    def test_each_finding_gets_its_own_accumulator(self):
        """``token_usage: TokenUsage = TokenUsage()`` is a mutable default
        that every finding then mutates in place. Pydantic deep-copies it per
        instance; if that ever changed, every subsystem in a run would share
        one accumulator and report the whole run's spend as its own."""
        a = SubsystemFinding(subsystem="A", threats=[])
        b = SubsystemFinding(subsystem="B", threats=[])
        assert a.token_usage is not b.token_usage

        a.token_usage.record(LLMResponse(content="", prompt_tokens=5, completion_tokens=1))
        assert a.token_usage.total_tokens == 6
        assert b.token_usage.available is False


class TestLLMConfigApiBase:
    @pytest.mark.parametrize(
        "api_base, expected",
        [
            (None, None),
            ("", None),
            ("   ", None),
            ("http://localhost:1234", "http://localhost:1234"),
            ("https://llm.example.com/v1", "https://llm.example.com/v1"),
            ("  http://127.0.0.1:1234  ", "http://127.0.0.1:1234"),
            ("http://[::1]:1234", "http://[::1]:1234"),
        ],
    )
    def test_valid_and_empty_api_base(self, api_base, expected):
        cfg = LLMConfig(
            provider="LM Studio Server",
            model_name="local",
            api_key="not-needed",
            api_base=api_base,
        )
        assert cfg.api_base == expected

    @pytest.mark.parametrize(
        "bad_url",
        [
            "file:///etc/passwd",
            "ftp://localhost:1234",
            "javascript:alert(1)",
            "localhost:1234",
            "http://",
            "https:///v1",
            "http://user:pass@localhost:1234",
            "https://token@localhost:1234",
            "http://localhost:notaport",
        ],
    )
    def test_rejects_unsafe_or_malformed_api_base(self, bad_url):
        with pytest.raises(ValidationError):
            LLMConfig(
                provider="LM Studio Server",
                model_name="local",
                api_key="not-needed",
                api_base=bad_url,
            )
