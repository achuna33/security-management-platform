// Service layer — receives trusted flag from middleware
function deleteAllUsers() {
    // In real app this would call the database
    return { deleted: true, count: 100 };
}

module.exports = { deleteAllUsers };
