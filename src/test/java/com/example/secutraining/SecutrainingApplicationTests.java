package com.example.secutraining;

import static org.assertj.core.api.Assertions.assertThat;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultHandlers.print;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.example.secutraining.controllers.AuthController;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecutrainingApplicationTests {

	@Autowired
	private MockMvc mvc;

	@Autowired
	private AuthController authController;

	@Test
	void contextLoads() {
		assertThat(this.authController).isNotNull();

	}
	
	//test d'accées par role
	@Test
	@WithMockUser(authorities = { "SCOPE_ROLE_USER" })
	public void shouldAccessProfile() throws Exception {
		this.mvc.perform(get("/api/demo/user")).andDo(print()).andExpect(status().isOk());
	}

	@Test
	@WithMockUser(authorities = { "SCOPE_ROLE_ADMIN" })
	public void shouldAccessAdmin() throws Exception {
		this.mvc.perform(get("/api/demo/admin")).andDo(print()).andExpect(status().isOk());
	}

	//Test GET "/api/demo" return ok status
	@Test
	@WithMockUser(authorities = { "SCOPE_ROLE_USER" })
	public void shouldAccessDemoAsUser() throws Exception {
		this.mvc.perform(get("/api/demo"))
			.andDo(print())
			.andExpect(status().isOk());
	}

	//Test POST "/api/demo" 
	@Test
	@WithMockUser(authorities = { "SCOPE_ROLE_ADMIN" })
	public void shouldPostDemoAsAdmin() throws Exception {
		this.mvc.perform(post("/api/demo")
				.contentType(MediaType.APPLICATION_JSON)
				.content("{\"content\": \"Test\"}"))
			.andDo(print())
			.andExpect(status().isOk());
	}

	//Test POST "/api/demo" renvoi 403 avec mauvais role 
	@Test
	@WithMockUser(authorities = { "SCOPE_ROLE_USER" }) 
	public void shouldDenyPostDemoAsUser() throws Exception {
		this.mvc.perform(post("/api/demo")
				.contentType(MediaType.APPLICATION_JSON)
				.content("{\"content\": \"Test\"}"))
			.andDo(print())
			.andExpect(status().isForbidden()); 
	}



	//verifier qu'il est impossible de ce connecter avec des id invalide
	@Test
	public void shouldFailAuthenticationWithInvalidCredentials() throws Exception {
		String invalidUserJson = """
					{
						"username": "invalid_user",
						"password": "wrong_password"
					}
				""";

		this.mvc.perform(post("/auth/login")
				.contentType(MediaType.APPLICATION_JSON)
				.content(invalidUserJson))
				.andDo(print())
				.andExpect(status().isUnauthorized());
	}

	//verifier que l'authentification fonctionne et retourne un token avec des id valides
	@Test
	public void shouldAuthenticateAndReturnToken() throws Exception {
		String userJson = """
				    {
				        "username": "bastien@example.com",
				        "password": "tacostacos"
				    }
				""";

		this.mvc.perform(post("/auth/login")
				.contentType(MediaType.APPLICATION_JSON)
				.content(userJson))
				.andDo(print())
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.token").exists())
				.andExpect(jsonPath("$.user.username").value("bastien@example.com"));
	}


}
