"""Errors the CLI shows: a stable code, a message, and what to do next."""


class Err(Exception):
    def __init__(self, code: str, msg: str, hint: str | None = None, address: str | None = None):
        super().__init__(msg)
        self.code = code
        self.msg = msg
        self.hint = hint
        self.address = address  # `not_mapped`: the CLI names the database that has it

    def as_dict(self) -> dict:
        d = {"code": self.code, "msg": self.msg}
        if self.hint:
            d["hint"] = self.hint
        if self.address:
            d["address"] = self.address
        return d


def bad_args(msg: str, hint: str | None = None) -> Err:
    return Err("bad_args", msg, hint)


def not_found(msg: str, hint: str | None = None) -> Err:
    return Err("not_found", msg, hint)
