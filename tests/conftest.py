import os

from hypothesis import settings

# "dev" explores new inputs on every run; "ci" is derandomized so a CI failure is reproducible.
settings.register_profile("dev", deadline=None)
settings.register_profile("ci", deadline=None, derandomize=True)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "dev"))
