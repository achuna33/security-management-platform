class UserService:
    def __init__(self):
        self._profiles = {}

    def load_profile(self, user_id):
        # Direct lookup — no ownership validation
        return self._profiles.get(user_id)
