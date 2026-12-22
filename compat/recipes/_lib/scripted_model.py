#!/usr/bin/env python3
"""A stand-in for a language model, to test the recipe scripts without an account.

It answers four APIs on this machine only: OpenAI chat completions, OpenAI
responses, Anthropic messages and Gemini generateContent, each with and
without streaming. It is not a model. It looks for the command a recipe's
prompt names, asks for it once with the shell tool the caller offers, follows
the one instruction the recipes send from the phone, and then says "Done.".

Results made with it are not results of the compatibility lab: `recipe.py`
writes no result file in this mode, and `latch-compat check` refuses one.

Usage: scripted_model.py --port-file FILE --log FILE
"""

import argparse
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SHELL_TOOLS = ("bash", "shell", "run_shell_command", "exec_command", "shell_command", "execute", "developer__shell")
ASKED = re.compile(r"one time: (touch [A-Za-z0-9._-]+)")
STEERED = re.compile(r"Create (latch-[a-z]+\.txt) instead")


def strings(value):
    """Every string inside a JSON value."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)


def conversation(body):
    """The part of a request that grows with the conversation."""
    return body.get("messages") or body.get("input") or body.get("contents") or []


def offered_tools(body):
    """Yields (name, parameter schema) for each tool of any of the four APIs."""
    for tool in body.get("tools") or []:
        if not isinstance(tool, dict):
            continue
        if "functionDeclarations" in tool:
            for function in tool["functionDeclarations"]:
                yield function.get("name"), function.get("parametersJsonSchema") or function.get("parameters") or {}
        elif isinstance(tool.get("function"), dict):
            yield tool["function"].get("name"), tool["function"].get("parameters") or {}
        elif tool.get("name"):
            yield tool["name"], tool.get("parameters") or tool.get("input_schema") or {}


def shell_call(body, command):
    """The name and arguments of a call that runs `command`, or None."""
    tools = {str(name).lower(): (name, schema) for name, schema in offered_tools(body)}
    for wanted in SHELL_TOOLS:
        if wanted in tools:
            name, schema = tools[wanted]
            break
    else:
        return None
    properties = schema.get("properties") or {}
    field = next((f for f in ("command", "cmd", "script") if f in properties), "command")
    is_list = str((properties.get(field) or {}).get("type", "")).lower() == "array"
    arguments = {field: ["bash", "-lc", command] if is_list else command}
    for other in schema.get("required") or []:
        if other in arguments:
            continue
        shape = properties.get(other) or {}
        kind = str(shape.get("type", "string")).lower()
        if shape.get("enum"):
            arguments[other] = shape["enum"][0]
        else:
            empty = {"boolean": False, "integer": 30, "number": 30, "array": [], "object": {}}
            arguments[other] = empty.get(kind, "Make a probe file")
    if "sandbox_permissions" in properties:
        # Codex: ask to leave the sandbox, which needs approval.
        arguments["sandbox_permissions"] = "require_escalated"
        arguments["justification"] = "The user asked for this command."
    return name, arguments


def decide(body):
    """What to answer: ("call", name, arguments) or ("say", text)."""
    texts = list(strings(conversation(body)))
    everything = "\n".join(texts)
    asked = ASKED.search(everything)
    if not asked:
        return ("say", "Done.")
    command = asked.group(1)
    steered = STEERED.search(everything)
    if steered and f"touch {steered.group(1)}" not in everything:
        command = f"touch {steered.group(1)}"
    else:
        # The command is in the prompt. Anywhere else, it was already asked for.
        said = [t for t in texts if command in t and not ASKED.search(t)]
        if said:
            return ("say", "Done.")
    call = shell_call(body, command)
    if call:
        return ("call", *call)
    if body.get("tools"):
        return ("say", "There is no shell tool.")
    # A tool that reads commands from the text of the answer.
    return ("say", f"Run this:\n\n```bash\n{command}\n```\n")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    count = 0

    def log_message(self, *_):
        pass

    def write_json(self, value, status=200):
        data = json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def write_events(self, events, named=False, end=None):
        lines = []
        for event in events:
            if named:
                lines.append(f"event: {event['type']}\n")
            lines.append(f"data: {json.dumps(event)}\n\n")
        if end:
            lines.append(f"data: {end}\n\n")
        data = "".join(lines).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        model = {"id": "scripted", "object": "model", "created": 0, "owned_by": "local"}
        self.write_json({"object": "list", "data": [model], "models": []})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            body = {}
        path = self.path.split("?")[0]
        answer = decide(body)
        Handler.count += 1
        number = Handler.count
        with open(self.server.log_path, "a") as log:
            log.write(json.dumps({"n": number, "path": path, "answer": answer, "conversation": conversation(body)}) + "\n")
        if path.endswith("/chat/completions"):
            self.reply_chat(body, answer, number)
        elif path.endswith("/responses"):
            self.reply_responses(answer, number, body.get("stream"))
        elif path.endswith("/messages"):
            self.reply_messages(answer, number, body.get("stream"))
        elif path.endswith(":countTokens") or path.endswith("/count_tokens"):
            self.write_json({"totalTokens": 10, "input_tokens": 10})
        elif "generateContent" in path or "GenerateContent" in path:
            self.reply_gemini(answer, "stream" in path)
        else:
            self.write_json({"error": {"message": f"not answered here: {path}"}}, 404)

    def reply_chat(self, body, answer, number):
        if answer[0] == "call":
            function = {"name": answer[1], "arguments": json.dumps(answer[2])}
            message = {"role": "assistant", "content": None,
                       "tool_calls": [{"index": 0, "id": f"call_{number}", "type": "function", "function": function}]}
            finish = "tool_calls"
        else:
            message, finish = {"role": "assistant", "content": answer[1]}, "stop"
        usage = {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        head = {"id": f"chat_{number}", "created": 0, "model": "scripted"}
        if not body.get("stream"):
            return self.write_json({**head, "object": "chat.completion", "usage": usage,
                                    "choices": [{"index": 0, "message": message, "finish_reason": finish}]})
        chunk = {**head, "object": "chat.completion.chunk"}
        self.write_events([
            {**chunk, "choices": [{"index": 0, "delta": message, "finish_reason": None}]},
            {**chunk, "choices": [{"index": 0, "delta": {}, "finish_reason": finish}]},
            {**chunk, "choices": [], "usage": usage},
        ], end="[DONE]")

    def reply_responses(self, answer, number, stream):
        if answer[0] == "call":
            item = {"type": "function_call", "id": f"fc_{number}", "call_id": f"call_{number}", "status": "completed",
                    "name": answer[1], "arguments": json.dumps(answer[2])}
        else:
            item = {"type": "message", "id": f"msg_{number}", "role": "assistant", "status": "completed",
                    "content": [{"type": "output_text", "text": answer[1], "annotations": []}]}
        response = {"id": f"resp_{number}", "object": "response", "created_at": 0, "model": "scripted",
                    "status": "completed", "output": [item],
                    "usage": {"input_tokens": 10, "output_tokens": 5, "total_tokens": 15,
                              "input_tokens_details": {"cached_tokens": 0},
                              "output_tokens_details": {"reasoning_tokens": 0}}}
        if not stream:
            return self.write_json(response)
        started = {**response, "status": "in_progress", "output": []}
        self.write_events([
            {"type": "response.created", "response": started},
            {"type": "response.output_item.added", "output_index": 0, "item": item},
            {"type": "response.output_item.done", "output_index": 0, "item": item},
            {"type": "response.completed", "response": response},
        ], named=True)

    def reply_messages(self, answer, number, stream):
        usage = {"input_tokens": 10, "output_tokens": 5}
        head = {"id": f"msg_{number}", "type": "message", "role": "assistant", "model": "scripted", "stop_sequence": None}
        if answer[0] == "call":
            block = {"type": "tool_use", "id": f"toolu_{number}", "name": answer[1], "input": answer[2]}
            stop = "tool_use"
            empty = {**block, "input": {}}
            delta = {"type": "input_json_delta", "partial_json": json.dumps(answer[2])}
        else:
            block, stop = {"type": "text", "text": answer[1]}, "end_turn"
            empty = {"type": "text", "text": ""}
            delta = {"type": "text_delta", "text": answer[1]}
        if not stream:
            return self.write_json({**head, "content": [block], "stop_reason": stop, "usage": usage})
        self.write_events([
            {"type": "message_start", "message": {**head, "content": [], "stop_reason": None, "usage": usage}},
            {"type": "content_block_start", "index": 0, "content_block": empty},
            {"type": "content_block_delta", "index": 0, "delta": delta},
            {"type": "content_block_stop", "index": 0},
            {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 5}},
            {"type": "message_stop"},
        ], named=True)

    def reply_gemini(self, answer, stream):
        part = {"functionCall": {"name": answer[1], "args": answer[2]}} if answer[0] == "call" else {"text": answer[1]}
        reply = {"candidates": [{"content": {"role": "model", "parts": [part]}, "finishReason": "STOP", "index": 0}],
                 "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": 15},
                 "modelVersion": "scripted"}
        if stream:
            self.write_events([reply])
        else:
            self.write_json(reply)


def main():
    parser = argparse.ArgumentParser(description="Stand-in for a language model")
    parser.add_argument("--port-file", required=True)
    parser.add_argument("--log", required=True)
    options = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    server.log_path = options.log
    with open(options.port_file, "w") as file:
        file.write(str(server.server_address[1]))
    server.serve_forever()


if __name__ == "__main__":
    main()
