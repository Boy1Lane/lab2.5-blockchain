import fs from "node:fs";
import path from "node:path";
import { artifacts, ethers, network } from "hardhat";

async function main() {
  const [deployer] = await ethers.getSigners();
  console.log(`Deploying FairSwapEscrow to network '${network.name}'...`);
  console.log(`Deployer: ${deployer.address}`);

  const factory = await ethers.getContractFactory("FairSwapEscrow");
  const escrow = await factory.deploy();
  await escrow.waitForDeployment();

  const address = await escrow.getAddress();
  const deployTx = escrow.deploymentTransaction();
  const chainId = Number((await ethers.provider.getNetwork()).chainId);

  console.log(`FairSwapEscrow deployed at: ${address}`);
  if (deployTx) {
    console.log(`Deployment tx: ${deployTx.hash}`);
  }

  const artifact = await artifacts.readArtifact("FairSwapEscrow");
  const outDir = path.resolve(__dirname, "../deployments");
  fs.mkdirSync(outDir, { recursive: true });
  const outFile = path.join(outDir, `${network.name}.json`);

  fs.writeFileSync(
    outFile,
    JSON.stringify(
      {
        contractName: "FairSwapEscrow",
        network: network.name,
        chainId,
        address,
        deployer: deployer.address,
        txHash: deployTx?.hash ?? null,
        deployedAt: new Date().toISOString(),
        abi: artifact.abi,
      },
      null,
      2
    ) + "\n",
    "utf8"
  );

  console.log(`Saved deployment artifact -> ${outFile}`);
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
