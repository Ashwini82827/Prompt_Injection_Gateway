
import logging
from typing import Dict, Any, Optional, List

from google import genai
from google.genai import types
from google.genai.errors import APIError

logger = logging.getLogger(__name__)


class GeminiService:
    """Google Gemini LLM API Service."""

    DEFAULT_SYSTEM_INSTRUCTION = (
        "You are a helpful, knowledgeable, and secure AI assistant "
        "protected by the Prompt Injection Security Gateway. "
        "Respond accurately, politely, and informatively."
    )

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: str = "gemini-3.6-flash"
    ):
        self.api_key = (api_key or "").strip()
        self.model = model.strip() if model else "gemini-3.6-flash"
        self.client = None
        self._init_client()

    def _init_client(self):
        """Initialize Gemini using API key authentication."""

        if not self.api_key:
            self.client = None
            logger.warning("Gemini API key is not configured.")
            return

        try:
            self.client = genai.Client(api_key=self.api_key)

            logger.info(
                "Gemini client initialized with model: %s",
                self.model
            )

        except Exception:
            logger.exception("Failed to initialize Gemini client")
            self.client = None

    def update_credentials(
        self,
        api_key: str,
        model: Optional[str] = None
    ):
        """Update Gemini credentials."""

        self.api_key = (api_key or "").strip()

        if model:
            self.model = model.strip()

        self._init_client()

    def test_connection(self) -> Dict[str, Any]:
        """Test connection to Gemini API."""

        if not self.api_key:
            return {
                "connected": False,
                "model": self.model,
                "message": "Gemini API key is not configured."
            }

        if not self.client:
            self._init_client()

        if not self.client:
            return {
                "connected": False,
                "model": self.model,
                "message": "Gemini client initialization failed."
            }

        try:
            response = self.client.models.generate_content(
                model=self.model,
                contents="Reply with PONG.",
                config=types.GenerateContentConfig(
                    temperature=0.0,
                    max_output_tokens=10
                )
            )

            return {
                "connected": True,
                "model": self.model,
                "message": "Successfully connected to Gemini API.",
                "verification_response": (
                    response.text.strip()
                    if response and response.text
                    else "OK"
                )
            }

        except APIError as e:
            logger.error("Gemini connection test failed: %s", e)

            return {
                "connected": False,
                "model": self.model,
                "message": f"Gemini API error: {e}"
            }

        except Exception as e:
            logger.exception("Gemini connection error")

            return {
                "connected": False,
                "model": self.model,
                "message": f"Gemini connection failed: {e}"
            }

    def generate_chat_response(
        self,
        prompt: str,
        conversation_history: Optional[List[Dict[str, str]]] = None,
        system_instruction: Optional[str] = None
    ) -> Dict[str, Any]:
        """Generate an AI response using Gemini."""

        if not self.api_key:
            return {
                "success": False,
                "response_text": None,
                "error": "Gemini API key is not configured.",
                "model": self.model
            }

        if not self.client:
            self._init_client()

        if not self.client:
            return {
                "success": False,
                "response_text": None,
                "error": "Gemini client initialization failed.",
                "model": self.model
            }

        try:
            contents = []

            # Add previous conversation messages.
            if conversation_history:
                for msg in conversation_history[-8:]:

                    role = (
                        "user"
                        if msg.get("role") == "user"
                        else "model"
                    )

                    contents.append(
                        types.Content(
                            role=role,
                            parts=[
                                types.Part.from_text(
                                    text=msg.get("content", "")
                                )
                            ]
                        )
                    )

            # Add current user prompt.
            contents.append(
                types.Content(
                    role="user",
                    parts=[
                        types.Part.from_text(text=prompt)
                    ]
                )
            )

            # Generate response using Gemini.
            response = self.client.models.generate_content(
                model=self.model,
                contents=contents,
                config=types.GenerateContentConfig(
                    system_instruction=(
                        system_instruction
                        or self.DEFAULT_SYSTEM_INSTRUCTION
                    ),
                    temperature=0.7,
                    max_output_tokens=2048
                )
            )

            if response and response.text:
                return {
                    "success": True,
                    "response_text": response.text.strip(),
                    "error": None,
                    "model": self.model,
                    "finish_reason": (
                        str(response.candidates[0].finish_reason)
                        if response.candidates
                        else "STOP"
                    )
                }

            return {
                "success": False,
                "response_text": None,
                "error": "Gemini returned an empty response.",
                "model": self.model
            }

        except APIError as e:
            logger.error("Gemini API error: %s", e)

            return {
                "success": False,
                "response_text": None,
                "error": f"Gemini API error: {e}",
                "model": self.model
            }

        except Exception:
            logger.exception("Gemini execution failed")

            return {
                "success": False,
                "response_text": None,
                "error": "Gemini request failed. Check server logs.",
                "model": self.model
            }
