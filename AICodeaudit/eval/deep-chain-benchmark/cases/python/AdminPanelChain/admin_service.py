class AdminPanelService:
    def get_all_users(self):
        return [{'id': 1, 'name': 'alice'}, {'id': 2, 'name': 'bob'}]

    def export_all_data(self):
        # Full data dump — should require admin but decorator doesn't cover this route
        return {'users': 'all', 'sensitive': 'full_export'}
