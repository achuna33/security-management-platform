from flask import Flask, request, jsonify
from admin_service import AdminPanelService

app = Flask(__name__)
service = AdminPanelService()

def admin_required(f):
    """Decorator that checks admin role — but only applied to /api/admin/*"""
    def wrapper(*args, **kwargs):
        role = request.headers.get('X-Role', '')
        if role != 'admin':
            return jsonify({'error': 'forbidden'}), 403
        return f(*args, **kwargs)
    wrapper.__name__ = f.__name__
    return wrapper

@app.route('/api/admin/users')
@admin_required
def list_users():
    return jsonify(service.get_all_users())

# Management endpoint NOT under /api/admin/* — decorator gap
@app.route('/open/export/data')
def export_data():
    # No @admin_required — accessible without authentication
    return jsonify(service.export_all_data())

if __name__ == '__main__':
    app.run(debug=True)
