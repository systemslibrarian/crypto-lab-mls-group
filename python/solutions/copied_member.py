def predict(scenario) -> list[bool]:
    info = scenario.info()
    copied = None    # the member whose secrets were copied
    inside = False   # True while the attacker can follow the group
    readable = set()

    for step in info["history"]:
        if step["event"] == "copy_member":
            copied, inside = step["member"], True
        elif step["event"] == "commit":
            # Every commit seals a fresh secret to all members except its author.
            # The attacker can open it as long as it is sealed to the copied member.
            if step["by"] == copied:
                inside = False
            # A removed member does not get the fresh secret either.
            if step["change"] == "remove" and step["member"] == copied:
                inside = False
        elif inside:  # a message, while the attacker follows the group
            readable.add(step["message"])

    # A message from before the copy is never in this set: its key was already deleted.
    return [name in readable for name in info["messages"]]
