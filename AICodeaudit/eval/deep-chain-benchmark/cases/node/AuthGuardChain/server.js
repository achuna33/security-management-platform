const express = require('express');
const { roleGuard } = require('./auth');
const { deleteAllUsers } = require('./userService');

const app = express();
app.use(roleGuard);

app.delete('/admin/users/all', (req, res) => {
    if (!req.isAdmin) {
        return res.status(403).json({ error: 'forbidden' });
    }
    const result = deleteAllUsers();
    res.json(result);
});

app.listen(3000);
