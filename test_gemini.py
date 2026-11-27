
import os
import time
from dotenv import load_dotenv
from google import genai

load_dotenv(override=True)

api_key = os.getenv("GEMINI_API_KEY")

if not api_key:
    print("API key not found!")
    exit()

client = genai.Client(
    api_key=api_key,
    http_options={"timeout": 30000}
)

models = [
    "gemini-3.8-flash",
    "gemini-3.7-flash",
    "gemini-3.6-flash",
    "gemini-3.5-flash",
    "gemini-3.1-flash-lite"
]

working_model = None

for model in models:

    print(f"\nTesting model: {model}", flush=True)

    try:
        response = client.models.generate_content(
            model=model,
            contents="Hello! Explain AI in one sentence."
        )

        if response and response.text:
            print("\nSUCCESS!")
            print("Working model:", model)
            print("AI Response:", response.text)

            working_model = model
            break

        print("Empty response received.")

    except Exception as e:
        print("Model failed:", str(e))

    time.sleep(2)

if working_model:
    print("\nRecommended model:", working_model)
else:
    print("\nNo model responded successfully.")
    print("Google API may be experiencing temporary issues.")
