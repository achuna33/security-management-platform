const orders = new Map();

function findOrderById(id) {
    return orders.get(id);
}

module.exports = { findOrderById };
