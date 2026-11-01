// Express auth middleware — role from client header (trust boundary violation)
function roleGuard(req, res, next) {
    const role = req.headers['x-user-role'];
    if (role === 'admin') {
        req.isAdmin = true;
        next();
    } else {
        req.isAdmin = false;
        next();
    }
}

module.exports = { roleGuard };
