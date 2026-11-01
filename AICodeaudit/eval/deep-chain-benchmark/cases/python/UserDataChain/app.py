from flask import Flask, request, jsonify
from user_service import UserService

app = Flask(__name__)
service = UserService()

@app.route('/profile/<int:user_id>')
def get_profile(user_id):
    # user_id from URL path — no check against session user
    profile = service.load_profile(user_id)
    if profile:
        return jsonify(profile)
    return jsonify({'error': 'not found'}), 404

if __name__ == '__main__':
    app.run(debug=True)
