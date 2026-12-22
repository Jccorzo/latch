<!-- expected -->
The agent calls a Latch hook before it uses a tool. The hook waits for the answer and passes it back, and the text of a reply is given to the model as the reason. If Latch gives no answer, the agent is expected to ask in its own way. This relies on {{name}} starting an agent that has hooks and loads the user's normal hook settings.
<!-- setup -->
1. Install Latch and run `latch init`. It adds the hooks to the settings of each supported agent it finds.
2. Run `latch pair` and scan the code with your phone.
3. Start {{name}} again, so that new sessions read the hooks.
4. Run `latch away on`, ask the agent to run a harmless command, and look for the request on your phone.
