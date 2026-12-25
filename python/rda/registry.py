"""The command table: `@command("name")` registers a handler taking the
request's `args` dict."""

COMMANDS = {}


def command(name):
    def register(fn):
        COMMANDS[name] = fn
        return fn

    return register
