package com.benchmark.rolefilter;

import javax.ws.rs.PUT;
import javax.ws.rs.Path;
import javax.ws.rs.Produces;
import javax.ws.rs.core.MediaType;

@Path("/config")
public class ConfigResource {

    private final ConfigUpdateService configUpdateService;

    public ConfigUpdateService getConfigUpdateService() { return configUpdateService; }

    public ConfigResource(ConfigUpdateService configUpdateService) {
        this.configUpdateService = configUpdateService;
    }

    @PUT
    @Path("/update")
    @Produces(MediaType.APPLICATION_JSON)
    public String update(String body) {
        return configUpdateService.applyConfig(body);
    }
}
