const { findOrderById } = require('./orderStore');

// Service layer — no ownership check against session user
function getOrderDetail(orderId) {
    return findOrderById(orderId);
}

module.exports = { getOrderDetail };
