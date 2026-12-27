import os
from dotenv import load_dotenv
from langchain_groq import ChatGroq

load_dotenv()

api_key = os.getenv("GROQ_API_KEY")

if not api_key:
    print("❌ Error: GROQ_API_KEY is missing in .env file!")
    raise SystemExit(1)

candidate_models = [
    "openai/gpt-oss-120b"
]

last_error = None

for model_name in candidate_models:
    try:
        llm = ChatGroq(model=model_name, groq_api_key=api_key)
        response = llm.invoke("Say 'DevAgent Step 1 is successful!'")
        print(f"✅ Success! Model: {model_name} | Response: {response.content}")
        break
    except Exception as e:
        last_error = e
        print(f"⚠️ Model {model_name} unavailable: {e}")
else:
    print(
        "❌ Connection Error: none of the configured Groq models were available. "
        "Update the model name in test_env.py to one that is enabled for your Groq account."
    )
    print(f"Last error: {last_error}")
    raise SystemExit(1)