import request from "supertest";
import { expect } from "chai";
import app from "../src/server.js";
import pool from "../config/db.js";

describe("Auth integration tests", function () {
  this.timeout(20000);

  const unique = Date.now();
  const testEmail = `test+${unique}@example.com`;
  const password = "Password123!";
  let refreshCookie;
  let accessToken;

  after(async () => {
    // cleanup created data
    try {
      await pool.query("DELETE FROM refresh_tokens WHERE user_id IN (SELECT id FROM users WHERE email = ?)", [testEmail]);
      await pool.query("DELETE FROM users WHERE email = ?", [testEmail]);
    } catch (err) {
      // ignore cleanup errors
    }
  });

  it("registers a user and returns tokens", async () => {
    const res = await request(app)
      .post("/api/auth/register")
      .send({ name: "Test User", email: testEmail, password });

    expect(res.status).to.equal(201);
    expect(res.body).to.have.property("accessToken");
    accessToken = res.body.accessToken;
    const setCookie = res.headers["set-cookie"];
    expect(setCookie).to.be.an("array");
    refreshCookie = setCookie.find((c) => c.startsWith("refreshToken="));
    expect(refreshCookie).to.exist;
  });

  it("logs in and returns access token and refresh cookie", async () => {
    const res = await request(app)
      .post("/api/auth/login")
      .send({ email: testEmail, password });

    expect(res.status).to.equal(200);
    expect(res.body).to.have.property("accessToken");
    const setCookie = res.headers["set-cookie"];
    expect(setCookie).to.be.an("array");
    refreshCookie = setCookie.find((c) => c.startsWith("refreshToken="));
    expect(refreshCookie).to.exist;
  });

  it("refreshes tokens using refresh cookie", async () => {
    const res = await request(app)
      .post("/api/auth/refresh")
      .set("Cookie", refreshCookie)
      .send();

    expect(res.status).to.equal(200);
    expect(res.body).to.have.property("accessToken");
    accessToken = res.body.accessToken;
  });

  it("accesses protected /me with access token", async () => {
    const res = await request(app)
      .get("/api/auth/me")
      .set("Authorization", `Bearer ${accessToken}`)
      .send();

    expect(res.status).to.equal(200);
    expect(res.body).to.have.property("user");
    expect(res.body.user).to.have.property("email", testEmail);
  });

  it("logout revokes refresh token and subsequent refresh fails", async () => {
    const out = await request(app)
      .post("/api/auth/logout")
      .set("Cookie", refreshCookie)
      .send();

    expect(out.status).to.equal(204);

    const after = await request(app)
      .post("/api/auth/refresh")
      .set("Cookie", refreshCookie)
      .send();

    expect(after.status).to.equal(401);
  });
});
