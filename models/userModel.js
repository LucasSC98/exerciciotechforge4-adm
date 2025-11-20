const bcrypt = require("bcryptjs");

class UserModel {
  constructor() {
    this.users = [];
    this.nextId = 1;
  }

  async addUser(user) {
    const hashedPassword = await bcrypt.hash(user.password, 10);
    const userWithHashedPassword = {
      id: this.nextId++,
      username: user.username,
      email: user.email,
      password: hashedPassword,
      role: user.role || "user",
    };
    this.users.push(userWithHashedPassword);
    return userWithHashedPassword;
  }

  // add admin user for testing
  addInitialAdmin() {
    const hashed = bcrypt.hashSync("admin123", 10);
    this.users.push({
      id: this.nextId++,
      username: "admin",
      email: "admin@example.com",
      password: hashed,
      role: "admin",
    });
  }

  findByUsername(username) {
    return this.users.find((user) => user.username === username);
  }

  findByEmail(email) {
    return this.users.find((user) => user.email === email);
  }
}

module.exports = new UserModel();
