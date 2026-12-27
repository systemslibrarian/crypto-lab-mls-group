def predict(scenario) -> list[bool]:
    info = scenario.info()
    epoch = 0
    epoch_of = {}  # for each message: the epoch in which it was sent

    for number, step in enumerate(info["history"], 1):
        print(number, step)
        if step["event"] == "commit":
            epoch += 1
        elif step["event"] == "send":
            epoch_of[step["message"]] = epoch
        # TODO: also handle "copy_member".
        # What does the attacker hold then? What does each later commit do to it?

    # One answer for each message, in this order: True if the attacker can read it.
    # For now this says that nothing can be read.
    return [False for name in info["messages"]]
