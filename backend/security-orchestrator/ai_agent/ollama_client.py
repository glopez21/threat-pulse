#!/usr/bin/env python3
"""
================================================================================
OLLAMA AI CLIENT
================================================================================
Integration with Ollama for local LLM inference.

Ollama (https://ollama.ai) provides local LLM inference without
needing cloud services. This client connects to a running Ollama
instance to provide AI-powered security analysis.

Models supported:
- llama3.2
- codellama
- mistral
- neural-chat

================================================================================
"""

import requests
import json
from typing import Optional, Dict, Any


class OllamaClient:
    """Client for connecting to Ollama local LLM server."""

    def __init__(self, host: str = "http://localhost:11434"):
        """
        Initialize Ollama client.

        Args:
            host: Ollama server host URL
        """
        self.host = host
        self.model = "llama3.2"
        self.system_prompt = """You are a cybersecurity expert AI assistant.
You help analyze security scan results, explain vulnerabilities,
and provide remediation recommendations.

Your responses should be:
- Clear and actionable
- Prioritized by risk level
- Include specific technical details when relevant
- Use common security frameworks (MITRE ATT&CK, CVE, etc.)

If you don't know something, say so rather than guessing."""

    def is_available(self) -> bool:
        """Check if Ollama server is available."""
        try:
            response = requests.get(f"{self.host}/api/tags", timeout=5)
            return response.status_code == 200
        except:
            return False

    def list_models(self) -> list:
        """List available Ollama models."""
        try:
            response = requests.get(f"{self.host}/api/tags", timeout=5)
            if response.status_code == 200:
                data = response.json()
                return [m["name"] for m in data.get("models", [])]
        except:
            pass
        return []

    def set_model(self, model_name: str):
        """Set the active model."""
        self.model = model_name

    def generate(
        self,
        prompt: str,
        system: Optional[str] = None,
        temperature: float = 0.7,
        max_tokens: int = 500,
    ) -> str:
        """
        Generate a response from the model.

        Args:
            prompt: User prompt
            system: Optional system prompt override
            temperature: Sampling temperature (0-1)
            max_tokens: Maximum tokens to generate

        Returns:
            Generated text response
        """
        system = system or self.system_prompt

        payload = {
            "model": self.model,
            "prompt": prompt,
            "system": system,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "stream": False,
        }

        try:
            response = requests.post(
                f"{self.host}/api/generate", json=payload, timeout=120
            )

            if response.status_code == 200:
                result = response.json()
                return result.get("response", "").strip()
            else:
                return f"Error: {response.status_code} - {response.text}"

        except requests.exceptions.Timeout:
            return "Error: Request timed out"
        except Exception as e:
            return f"Error: {str(e)}"

    def query(self, question: str, context: str = "") -> str:
        """
        Query the AI with a security question.

        Args:
            question: The question to ask
            context: Optional context from scan results

        Returns:
            AI response
        """
        # Build prompt with context
        if context:
            prompt = f"""Context from security scans:
```
{context}
```

Question: {question}

Provide a detailed, actionable response focusing on:
1. Key findings
2. Risk prioritization
3. Recommended actions
4. Any additional investigation needed"""
        else:
            prompt = question

        return self.generate(prompt)

    def analyze_scan_results(self, scan_data: Dict[str, Any]) -> str:
        """
        Analyze security scan results.

        Args:
            scan_data: Dictionary containing scan results

        Returns:
            AI analysis
        """
        summary = json.dumps(scan_data, indent=2)

        prompt = f"""Analyze these security scan results and provide:
1. Summary of findings
2. Critical vulnerabilities (if any)
3. Recommended remediation steps
4. Next steps for further investigation

Scan Results:
```
{summary}
```"""

        return self.generate(prompt, temperature=0.3)

    def explain_vulnerability(self, vuln_name: str, severity: str) -> str:
        """
        Explain a vulnerability in plain terms.

        Args:
            vuln_name: Name/ID of vulnerability
            severity: Severity level

        Returns:
            Explanation
        """
        prompt = f"""Explain this security vulnerability to a security analyst:

Vulnerability: {vulnerable_name}
Severity: {severity}

Provide:
- What it is / how it works
- Potential impact if exploited
- How to verify it exists
- How to remediate
- Reference links if applicable"""

        return self.generate(prompt, temperature=0.5)


# Demo function to test the client
def demo():
    """Demo the Ollama client."""
    print("=" * 60)
    print("Ollama AI Client Demo")
    print("=" * 60)

    client = OllamaClient()

    # Check availability
    print(f"\nOllama available: {client.is_available()}")

    if client.is_available():
        # List models
        models = client.list_models()
        print(f"Available models: {models}")

        # Test query
        print("\nTesting AI query...")
        response = client.query(
            "What are the top 5 network vulnerabilities to check for?"
        )
        print(f"\nAI Response:\n{response}")
    else:
        print("\nOllama not running. Start it with: ollama serve")
        print("Then pull a model: ollama pull llama3.2")


if __name__ == "__main__":
    demo()
