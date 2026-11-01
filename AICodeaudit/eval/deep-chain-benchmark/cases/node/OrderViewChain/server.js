const express = require('express');
const { getOrderDetail } = require('./orderService');

const app = express();

app.get('/orders/:orderId', (req, res) => {
    const orderId = req.params.orderId;
    const order = getOrderDetail(orderId);
    if (order) {
        res.json(order);
    } else {
        res.status(404).json({ error: 'not found' });
    }
});

app.listen(3000);
