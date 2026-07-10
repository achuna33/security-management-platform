package com.example.vuln.service;

import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;

@Service
public class CommandExecutionService {

    public String executeCommand(String command) {
        StringBuilder output = new StringBuilder();

        try {
            Process process = Runtime.getRuntime().exec(command);

            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream()));

            String line;
            while ((line = reader.readLine()) != null) {
                output.append(line).append("\n");
            }

            BufferedReader errorReader = new BufferedReader(
                    new InputStreamReader(process.getErrorStream()));

            while ((line = errorReader.readLine()) != null) {
                output.append("ERROR: " + line).append("\n");
            }

            int exitCode = process.waitFor();
            output.append("Exit code: " + exitCode);

        } catch (IOException | InterruptedException e) {
            output.append("Execution failed: " + e.getMessage());
        }

        return output.toString();
    }

    public String executeCommandWithParams(String command, String params) {
        StringBuilder output = new StringBuilder();

        try {
            String fullCommand = command + " " + params;
            Process process = Runtime.getRuntime().exec(fullCommand);

            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream()));

            String line;
            while ((line = reader.readLine()) != null) {
                output.append(line).append("\n");
            }

            int exitCode = process.waitFor();
            output.append("Exit code: " + exitCode);

        } catch (IOException | InterruptedException e) {
            output.append("Execution failed: " + e.getMessage());
        }

        return output.toString();
    }
}
