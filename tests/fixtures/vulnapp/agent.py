# Intentionally vulnerable sample for codesieve tests. Do not deploy.
def run_agent(client, question):
    completion = client.messages.create(model="claude-opus-5-5", max_tokens=512,
                                        messages=[{"role": "user", "content": question}])
    exec(completion.content[0].text)
