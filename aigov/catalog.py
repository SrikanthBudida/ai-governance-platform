"""Default catalog of public AI services and their domains.

`status` is the organisation-wide default; per-group overrides live in the
`group_policies` table. These defaults are only an example policy — edit them
in the dashboard or via the API to match your organisation.
"""

DEFAULT_TOOLS = [
    # name, vendor, category, domains, default status, risk, notes
    ("Microsoft 365 Copilot", "Microsoft", "Assistant", ["copilot.microsoft.com", "m365.cloud.microsoft"], "approved", "low",
     "Enterprise data protection with work account"),
    ("ChatGPT", "OpenAI", "Chatbot", ["chatgpt.com", "chat.openai.com"], "review", "medium", "Allowed only via enterprise workspace"),
    ("Claude", "Anthropic", "Chatbot", ["claude.ai"], "review", "medium", ""),
    ("Gemini", "Google", "Chatbot", ["gemini.google.com"], "review", "medium", ""),
    ("GitHub Copilot", "GitHub", "Code assistant", ["copilot.github.com", "api.githubcopilot.com"], "blocked", "medium",
     "Approved for Engineering via group policy"),
    ("Perplexity", "Perplexity AI", "AI search", ["perplexity.ai"], "review", "medium", ""),
    ("DeepSeek", "DeepSeek", "Chatbot", ["deepseek.com", "chat.deepseek.com"], "blocked", "high", "Data residency concerns"),
    ("Character.AI", "Character Technologies", "Companion", ["character.ai"], "blocked", "high", "No business use"),
    ("Poe", "Quora", "Aggregator", ["poe.com"], "blocked", "high", "Routes data to many third-party models"),
    ("Hugging Face", "Hugging Face", "Model hub", ["huggingface.co"], "review", "medium", ""),
    ("Midjourney", "Midjourney", "Image generation", ["midjourney.com"], "blocked", "medium", ""),
    ("Otter.ai", "Otter.ai", "Meeting transcription", ["otter.ai"], "blocked", "high", "Records meetings — consent and DLP risk"),
    ("Grammarly", "Grammarly", "Writing assistant", ["grammarly.com"], "review", "medium", "Sends typed text to vendor"),
    ("Mistral Le Chat", "Mistral AI", "Chatbot", ["chat.mistral.ai"], "review", "medium", ""),
]

# Keywords that suggest an *unknown* domain may be an AI service (shadow AI candidates).
AI_HINTS = ("gpt", "llm", "openai", "chatbot", "copilot", "genai", "-ai.", ".ai", "aichat", "ai-")
