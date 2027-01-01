"""Unified model registry — single source of truth for providers and models.

To add or update a model, edit the MODELS list below. No other files need to change.
Last reviewed: 2026-09-26

Provider model listing pages:
  - Anthropic:  https://platform.claude.com/docs/en/about-claude/models/overview
  - OpenAI:     https://developers.openai.com/api/docs/models
  - Google AI:  https://ai.google.dev/gemini-api/docs/models
  - Mistral:    https://docs.mistral.ai/getting-started/models/models_overview
  - Groq:       https://console.groq.com/docs/models
  - DeepSeek:   https://api-docs.deepseek.com/quick_start/models
  - OpenRouter: https://openrouter.ai/models
  - TrustedRouter: https://api.trustedrouter.com/v1/models
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ProviderInfo:
    """Provider-level metadata (auth, routing, UI text)."""

    name: str  # Display name: "OpenAI", "Anthropic", etc.
    provider_key: str  # Routing key used in LLMConfig.provider
    litellm_prefix: str  # Prefix for LiteLLM model routing
    env_var: str | None = None
    needs_api_key: bool = True
    needs_api_base: bool = False
    default_api_base: str | None = None
    api_key_url: str = ""
    setup_instructions: str = ""


@dataclass(frozen=True)
class ModelInfo:
    """Per-model metadata."""

    model_id: str  # API model identifier
    provider_key: str  # Must match a ProviderInfo.provider_key
    default_tokens: int = 64000
    max_tokens: int = 128000
    uses_max_completion_tokens: bool = False  # OpenAI reasoning models
    supports_thinking: bool = False  # Gemini: response carries thinking blocks
    supports_vision: bool = False  # Accepts image inputs (architecture/DFD uploads)
    supports_tools: bool = True
    help_text: str = ""


# ---------------------------------------------------------------------------
# Provider registry — keyed by display name
# ---------------------------------------------------------------------------

PROVIDERS: dict[str, ProviderInfo] = {
    "OpenAI": ProviderInfo(
        name="OpenAI",
        provider_key="OpenAI API",
        litellm_prefix="",
        env_var="OPENAI_API_KEY",
        api_key_url="https://platform.openai.com/account/api-keys",
        setup_instructions=(
            "1. Enter your [OpenAI API key](https://platform.openai.com/account/api-keys) "
            "and chosen model below 🔑\n"
            "2. Provide details of the application that you would like to threat model  📝\n"
            "3. Generate a threat list, attack tree and/or mitigating controls for your application 🚀"
        ),
    ),
    "Anthropic": ProviderInfo(
        name="Anthropic",
        provider_key="Anthropic API",
        litellm_prefix="anthropic/",
        env_var="ANTHROPIC_API_KEY",
        api_key_url="https://console.anthropic.com/settings/keys",
        setup_instructions=(
            "1. Enter your [Anthropic API key](https://console.anthropic.com/settings/keys) "
            "and chosen model below 🔑\n"
            "2. Provide details of the application that you would like to threat model  📝\n"
            "3. Generate a threat list, attack tree and/or mitigating controls for your application 🚀"
        ),
    ),
    "Google AI": ProviderInfo(
        name="Google AI",
        provider_key="Google AI API",
        litellm_prefix="gemini/",
        env_var="GOOGLE_API_KEY",
        api_key_url="https://makersuite.google.com/app/apikey",
        setup_instructions=(
            "1. Enter your [Google AI API key](https://makersuite.google.com/app/apikey) "
            "and chosen model below 🔑\n"
            "2. Provide details of the application that you would like to threat model  📝\n"
            "3. Generate a threat list, attack tree and/or mitigating controls for your application 🚀"
        ),
    ),
    "Mistral": ProviderInfo(
        name="Mistral",
        provider_key="Mistral API",
        litellm_prefix="mistral/",
        env_var="MISTRAL_API_KEY",
        api_key_url="https://console.mistral.ai/api-keys/",
        setup_instructions=(
            "1. Enter your [Mistral API key](https://console.mistral.ai/api-keys/) "
            "and chosen model below 🔑\n"
            "2. Provide details of the application that you would like to threat model  📝\n"
            "3. Generate a threat list, attack tree and/or mitigating controls for your application 🚀"
        ),
    ),
    "Groq": ProviderInfo(
        name="Groq",
        provider_key="Groq API",
        litellm_prefix="groq/",
        env_var="GROQ_API_KEY",
        api_key_url="https://console.groq.com/keys",
        setup_instructions=(
            "1. Enter your [Groq API key](https://console.groq.com/keys) "
            "and chosen model below 🔑\n"
            "2. Provide details of the application that you would like to threat model  📝\n"
            "3. Generate a threat list, attack tree and/or mitigating controls for your application 🚀"
        ),
    ),
    "DeepSeek": ProviderInfo(
        name="DeepSeek",
        provider_key="DeepSeek API",
        litellm_prefix="deepseek/",
        env_var="DEEPSEEK_API_KEY",
        api_key_url="https://platform.deepseek.com/api_keys",
        setup_instructions=(
            "1. Enter your [DeepSeek API key](https://platform.deepseek.com/api_keys) "
            "and chosen model below 🔑\n"
            "2. Provide details of the application that you would like to threat model  📝\n"
            "3. Generate a threat list, attack tree and/or mitigating controls for your application 🚀"
        ),
    ),
    "OpenRouter": ProviderInfo(
        name="OpenRouter",
        provider_key="OpenRouter API",
        litellm_prefix="openrouter/",
        env_var="OPENROUTER_API_KEY",
        api_key_url="https://openrouter.ai/settings/keys",
        setup_instructions=(
            "1. Enter your [OpenRouter API key](https://openrouter.ai/settings/keys) "
            "and chosen model below 🔑\n"
            "2. Provide details of the application that you would like to threat model  📝\n"
            "3. Generate a threat list, attack tree and/or mitigating controls for your application 🚀"
        ),
    ),
    "TrustedRouter": ProviderInfo(
        name="TrustedRouter",
        provider_key="TrustedRouter API",
        litellm_prefix="openai/",
        env_var="TRUSTEDROUTER_API_KEY",
        default_api_base="https://api.trustedrouter.com/v1",
        api_key_url="https://trustedrouter.com/console/api-keys?utm_source=stride-gpt",
        setup_instructions=(
            "1. Enter your [TrustedRouter API key](https://trustedrouter.com/console/api-keys?utm_source=stride-gpt) "
            "and chosen model below 🔑\n"
            "2. Provide details of the application that you would like to threat model  📝\n"
            "3. Generate a threat list, attack tree and/or mitigating controls for your application 🚀"
        ),
    ),
    "LM Studio": ProviderInfo(
        name="LM Studio",
        provider_key="LM Studio Server",
        litellm_prefix="openai/",
        env_var=None,
        needs_api_key=False,
        needs_api_base=True,
        default_api_base="http://localhost:1234",
        setup_instructions=(
            "1. Configure your LM Studio Server endpoint below (defaults to http://localhost:1234) 🔧\n"
            "2. Optionally enter an API key if your LM Studio Server requires authentication 🔑\n"
            "3. Provide details of the application that you would like to threat model 📝\n"
            "4. Generate a threat list, attack tree and/or mitigating controls for your application 🚀"
        ),
    ),
}


# ---------------------------------------------------------------------------
# Model registry — order determines UI display order per provider
# ---------------------------------------------------------------------------

MODELS: list[ModelInfo] = [
    # --- OpenAI ---
    ModelInfo(
        model_id="gpt-6-astra",
        provider_key="OpenAI API",
        default_tokens=128000,
        max_tokens=1050000,
        uses_max_completion_tokens=True,
        supports_vision=True,
        help_text="GPT-6 Astra is OpenAI's most capable model, built for the hardest end-to-end work.",
    ),
    ModelInfo(
        model_id="gpt-6-sol",
        provider_key="OpenAI API",
        default_tokens=128000,
        max_tokens=1050000,
        uses_max_completion_tokens=True,
        supports_vision=True,
        help_text="GPT-6 Sol balances intelligence and cost for complex coding and agentic workflows.",
    ),
    ModelInfo(
        model_id="gpt-6-luna",
        provider_key="OpenAI API",
        default_tokens=128000,
        max_tokens=1050000,
        uses_max_completion_tokens=True,
        supports_vision=True,
        help_text="GPT-6 Luna is the most efficient option for focused, high-volume tasks.",
    ),
    # --- Anthropic ---
    # Thinking is on by default for every model below, so none sets
    # supports_thinking. They reject the legacy
    # thinking={"type": "enabled", "budget_tokens": N} kwarg with a 400.
    ModelInfo(
        model_id="claude-sonnet-5-5",
        provider_key="Anthropic API",
        default_tokens=64000,
        max_tokens=1000000,
        supports_vision=True,
        help_text="Claude Sonnet 5.5 offers the best balance of speed and intelligence.",
    ),
    ModelInfo(
        model_id="claude-opus-5-5",
        provider_key="Anthropic API",
        default_tokens=64000,
        max_tokens=1000000,
        supports_vision=True,
        help_text="Claude Opus 5.5 is the current Opus model, built for long-running agentic work.",
    ),
    ModelInfo(
        model_id="claude-fable-5-1",
        provider_key="Anthropic API",
        default_tokens=64000,
        max_tokens=1000000,
        supports_vision=True,
        help_text="Claude Fable 5.1 targets demanding reasoning and long-horizon agentic work.",
    ),
    ModelInfo(
        model_id="claude-opus-4-8",
        provider_key="Anthropic API",
        default_tokens=64000,
        max_tokens=1000000,
        supports_vision=True,
        help_text="Claude Opus 4.8 is the previous-generation Opus, still available for users mid-engagement.",
    ),
    ModelInfo(
        model_id="claude-haiku-5-5",
        provider_key="Anthropic API",
        default_tokens=64000,
        max_tokens=1000000,
        supports_vision=True,
        help_text="Claude Haiku 5.5 is the fastest and most cost-effective Claude model.",
    ),
    # --- Google AI ---
    ModelInfo(
        model_id="gemini-3.8-flash",
        provider_key="Google AI API",
        default_tokens=200000,
        max_tokens=1000000,
        supports_thinking=True,
        supports_vision=True,
        help_text="Gemini 3.8 Flash is Google's latest model, tuned for long-horizon agentic work.",
    ),
    ModelInfo(
        model_id="gemini-3.1-pro-preview",
        provider_key="Google AI API",
        default_tokens=200000,
        max_tokens=1000000,
        supports_thinking=True,
        supports_vision=True,
        help_text="Gemini 3.1 Pro is Google's most capable model with 1M context.",
    ),
    ModelInfo(
        model_id="gemini-3.1-flash-lite",
        provider_key="Google AI API",
        default_tokens=200000,
        max_tokens=1000000,
        supports_thinking=True,
        supports_vision=True,
        help_text="Gemini 3.1 Flash Lite is the most cost-efficient option with 1M context.",
    ),
    ModelInfo(
        model_id="gemini-3-flash-preview",
        provider_key="Google AI API",
        default_tokens=200000,
        max_tokens=1000000,
        supports_thinking=True,
        supports_vision=True,
        help_text="Gemini 3 Flash is optimized for speed with 1M context.",
    ),
    # --- Mistral ---
    ModelInfo(
        model_id="mistral-large-2512",
        provider_key="Mistral API",
        default_tokens=64000,
        max_tokens=128000,
        help_text="Mistral Large 3 offers premium capabilities.",
    ),
    ModelInfo(
        model_id="mistral-small-2603",
        provider_key="Mistral API",
        default_tokens=64000,
        max_tokens=256000,
        supports_vision=True,
        help_text="Mistral Small 4 merges reasoning, vision, and coding in a 256k-context model.",
    ),
    ModelInfo(
        model_id="mistral-medium-3-5",
        provider_key="Mistral API",
        default_tokens=64000,
        max_tokens=256000,
        supports_vision=True,
        help_text="Mistral Medium 3.5 is a frontier-class multimodal model for agentic and coding work.",
    ),
    # --- Groq ---
    ModelInfo(
        model_id="openai/gpt-oss-120b",
        provider_key="Groq API",
        default_tokens=64000,
        max_tokens=131072,
        help_text="GPT-OSS 120B is an open-source reasoning model on Groq.",
    ),
    ModelInfo(
        model_id="openai/gpt-oss-20b",
        provider_key="Groq API",
        default_tokens=64000,
        max_tokens=131072,
        help_text="GPT-OSS 20B is a fast open-source model on Groq.",
    ),
    ModelInfo(
        model_id="llama-3.3-70b-versatile",
        provider_key="Groq API",
        default_tokens=64000,
        max_tokens=131072,
        help_text="Llama 3.3 70B excels at general-purpose tasks.",
    ),
    ModelInfo(
        model_id="qwen/qwen3.8-27b",
        provider_key="Groq API",
        default_tokens=64000,
        max_tokens=131072,
        supports_vision=True,
        help_text="Qwen3.8 27B is a multimodal model on Groq's preview tier.",
    ),
    # --- DeepSeek ---
    ModelInfo(
        model_id="deepseek-flash",
        provider_key="DeepSeek API",
        default_tokens=64000,
        max_tokens=1000000,
        help_text="DeepSeek Flash (V4.1) is DeepSeek's recommended default: fast, cheap, 1M context.",
    ),
    ModelInfo(
        model_id="deepseek-v4-pro",
        provider_key="DeepSeek API",
        default_tokens=64000,
        max_tokens=1000000,
        help_text="DeepSeek V4 Pro is the larger tier, with stronger reasoning and coding.",
    ),
    # --- OpenRouter ---
    # A shortlist of tool-capable models; the wizard's "Custom" option takes any
    # other slug from https://openrouter.ai/models. Context lengths are
    # OpenRouter's, which can differ from the upstream provider's.
    ModelInfo(
        model_id="anthropic/claude-opus-5.5",
        provider_key="OpenRouter API",
        default_tokens=64000,
        max_tokens=1000000,
        supports_vision=True,
        help_text="Claude Opus 5.5 routed via OpenRouter.",
    ),
    ModelInfo(
        model_id="anthropic/claude-sonnet-5",
        provider_key="OpenRouter API",
        default_tokens=64000,
        max_tokens=1000000,
        supports_vision=True,
        help_text="Claude Sonnet 5 routed via OpenRouter.",
    ),
    ModelInfo(
        model_id="openai/gpt-6-astra",
        provider_key="OpenRouter API",
        default_tokens=128000,
        max_tokens=1050000,
        supports_vision=True,
        help_text="GPT-6 Astra routed via OpenRouter.",
    ),
    ModelInfo(
        model_id="google/gemini-3.8-flash",
        provider_key="OpenRouter API",
        default_tokens=64000,
        max_tokens=1048576,
        supports_vision=True,
        help_text="Gemini 3.8 Flash routed via OpenRouter: fast and cheap.",
    ),
    ModelInfo(
        model_id="deepseek/deepseek-v4.1-flash",
        provider_key="OpenRouter API",
        default_tokens=64000,
        max_tokens=1048576,
        help_text="DeepSeek V4.1 Flash routed via OpenRouter.",
    ),
    ModelInfo(
        model_id="moonshotai/kimi-k3",
        provider_key="OpenRouter API",
        default_tokens=64000,
        max_tokens=1048576,
        help_text="Kimi K3 routed via OpenRouter.",
    ),
    # --- TrustedRouter ---
    # A shortlist of tool-capable models; the wizard's "Custom" option takes any
    # other id from https://api.trustedrouter.com/v1/models. Context lengths and
    # image support are taken from that list.
    ModelInfo(
        model_id="anthropic/claude-opus-5.5",
        provider_key="TrustedRouter API",
        default_tokens=64000,
        max_tokens=1000000,
        supports_vision=True,
        help_text="Claude Opus 5.5 routed via TrustedRouter.",
    ),
    ModelInfo(
        model_id="anthropic/claude-sonnet-5.5",
        provider_key="TrustedRouter API",
        default_tokens=64000,
        max_tokens=1000000,
        supports_vision=True,
        help_text="Claude Sonnet 5.5 routed via TrustedRouter.",
    ),
    ModelInfo(
        model_id="openai/gpt-6-astra",
        provider_key="TrustedRouter API",
        default_tokens=128000,
        max_tokens=1050000,
        supports_vision=True,
        help_text="GPT-6 Astra routed via TrustedRouter.",
    ),
    ModelInfo(
        model_id="openai/gpt-6.1-sol",
        provider_key="TrustedRouter API",
        default_tokens=128000,
        max_tokens=1050000,
        supports_vision=True,
        help_text="GPT-6.1 Sol routed via TrustedRouter.",
    ),
    ModelInfo(
        model_id="google/gemini-3.8-flash",
        provider_key="TrustedRouter API",
        default_tokens=64000,
        max_tokens=1048576,
        supports_vision=True,
        help_text="Gemini 3.8 Flash routed via TrustedRouter.",
    ),
    ModelInfo(
        model_id="deepseek/deepseek-v4.1-flash",
        provider_key="TrustedRouter API",
        default_tokens=64000,
        max_tokens=1048576,
        supports_vision=True,
        help_text="DeepSeek V4.1 Flash routed via TrustedRouter.",
    ),
    ModelInfo(
        model_id="moonshotai/kimi-k3",
        provider_key="TrustedRouter API",
        default_tokens=64000,
        max_tokens=1048576,
        supports_vision=True,
        help_text="Kimi K3 routed via TrustedRouter.",
    ),
    ModelInfo(
        model_id="x-ai/grok-4.7",
        provider_key="TrustedRouter API",
        default_tokens=64000,
        max_tokens=500000,
        supports_vision=True,
        help_text="Grok 4.7 routed via TrustedRouter.",
    ),
    ModelInfo(
        model_id="qwen/qwen3.8-max",
        provider_key="TrustedRouter API",
        default_tokens=64000,
        max_tokens=1000000,
        supports_vision=True,
        help_text="Qwen3.8 Max routed via TrustedRouter.",
    ),
    ModelInfo(
        model_id="z-ai/glm-5.3",
        provider_key="TrustedRouter API",
        default_tokens=64000,
        max_tokens=1048576,
        supports_vision=True,
        help_text="GLM 5.3 routed via TrustedRouter.",
    ),
    ModelInfo(
        model_id="mistralai/mistral-large-4",
        provider_key="TrustedRouter API",
        default_tokens=64000,
        max_tokens=1048576,
        supports_vision=True,
        help_text="Mistral Large 4 routed via TrustedRouter.",
    ),
    ModelInfo(
        model_id="minimax/minimax-m4",
        provider_key="TrustedRouter API",
        default_tokens=64000,
        max_tokens=1048576,
        supports_vision=True,
        help_text="MiniMax M4 routed via TrustedRouter.",
    ),
    ModelInfo(
        model_id="meta-llama/llama-4-maverick",
        provider_key="TrustedRouter API",
        default_tokens=64000,
        max_tokens=524288,
        supports_vision=True,
        help_text="Llama 4 Maverick routed via TrustedRouter.",
    ),
    # --- LM Studio (no static models — discovered at runtime) ---
]

# Build lookup indexes at import time
_PROVIDER_BY_KEY: dict[str, ProviderInfo] = {
    p.provider_key: p for p in PROVIDERS.values()
}
_MODEL_LOOKUP: dict[tuple[str, str], ModelInfo] = {
    (m.provider_key, m.model_id): m for m in MODELS
}
_COMPLETION_TOKEN_IDS: set[str] = {
    m.model_id for m in MODELS if m.uses_max_completion_tokens
}
_THINKING_LOOKUP: set[tuple[str, str]] = {
    (m.provider_key, m.model_id) for m in MODELS if m.supports_thinking
}
_VISION_LOOKUP: set[tuple[str, str]] = {
    (m.provider_key, m.model_id) for m in MODELS if m.supports_vision
}


# ---------------------------------------------------------------------------
# Convenience functions
# ---------------------------------------------------------------------------


def get_models_for_provider(provider_key: str) -> list[ModelInfo]:
    """Return models for a provider, in UI display order."""
    return [m for m in MODELS if m.provider_key == provider_key]


def get_model(provider_key: str, model_id: str) -> ModelInfo | None:
    """Look up a specific model by provider key and model ID."""
    return _MODEL_LOOKUP.get((provider_key, model_id))


def get_provider_by_key(provider_key: str) -> ProviderInfo | None:
    """Look up a provider by its routing key (e.g. 'OpenAI API')."""
    return _PROVIDER_BY_KEY.get(provider_key)


def get_litellm_prefix(provider_key: str) -> str:
    """Return the LiteLLM model prefix for a provider key."""
    provider = _PROVIDER_BY_KEY.get(provider_key)
    return provider.litellm_prefix if provider else ""


def model_uses_completion_tokens(model_id: str) -> bool:
    """True if this model uses max_completion_tokens instead of max_tokens."""
    return model_id in _COMPLETION_TOKEN_IDS


def model_supports_thinking(provider_key: str, model_id: str) -> bool:
    """True if this model supports extended thinking / reasoning mode."""
    return (provider_key, model_id) in _THINKING_LOOKUP


def model_supports_vision(provider_key: str, model_id: str) -> bool:
    """True if this model accepts image inputs (e.g. architecture/DFD uploads)."""
    return (provider_key, model_id) in _VISION_LOOKUP
