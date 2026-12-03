# Deployment Runbook: Microsoft Fabric (Git Integration & `fabric-cicd`)

Generated PBIP projects are Git-ready and portable across environments via the `SourcePath` M parameter in `*.SemanticModel/definition/expressions.tmdl`.

## Option 1: Fabric Git Integration
1. Commit the generated `<ProjectName>/` folder (`*.pbip`, `*.SemanticModel/`, `*.Report/`) to your repository.
2. In the Microsoft Fabric workspace, open **Workspace settings -> Git integration** and connect the branch and folder.
3. Click **Update all** in Source Control to sync the semantic model and PBIR report into Fabric.
4. Update the `SourcePath` parameter in Semantic Model settings to point to your Lakehouse/OneLake or cloud storage path, then trigger a dataset refresh.

## Option 2: Automated CI/CD with `fabric-cicd` + GitHub OIDC

Use a Microsoft Entra ID Service Principal with GitHub Actions OIDC (no long-lived client secrets):

1. Create an App Registration in Entra ID and add a **Federated Credential** for your GitHub repo/environment (`main`).
2. Grant the Service Principal **Contributor** access to the target Fabric workspaces (`dev`, `prod`) and enable **Service principals can use Fabric APIs** in the Fabric Admin Portal.
3. Store `FABRIC_TENANT_ID`, `FABRIC_CLIENT_ID`, and `FABRIC_WORKSPACE_ID` as GitHub Environment variables/secrets.
4. Use `azure/login@v2` with OIDC (`id-token: write`) and run `fabric-cicd` with a parameter file (`parameter.yml`) to rewrite `SourcePath` per environment (`dev` vs `prod`) during deployment.
