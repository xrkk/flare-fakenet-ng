# Copyright 2026 Google LLC
"""Explicit fixed exit backends; never a fallback or a caller-supplied factory."""
SPE = 'silent-process-exit-v1'
DEBUG = 'debug-events-v1'
BACKENDS = (SPE, DEBUG)


def validate(value):
    if not isinstance(value, str) or value not in BACKENDS:
        raise ValueError('unsupported exit evidence backend')
    return value


def retention(backend, *args, **kwargs):
    validate(backend)
    if backend == SPE:
        from fakenet.mcp.exit_retention import ExitRetention
        return ExitRetention(*args, **kwargs)
    from fakenet.mcp.debug_exit_retention import DebugExitRetention
    return DebugExitRetention(*args, **kwargs)
