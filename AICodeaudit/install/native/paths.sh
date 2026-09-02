# 安装目录布局检测（开发仓库 vs 打包后的 native 安装包）
# 由 install/native/*.sh source；需已设置 INSTALL_DIR

# 安装包根目录：.../aicodeaudit-native-0.0.1 或 git 仓库根
native_root_dir() {
  cd "$INSTALL_DIR/../.." && pwd
}

# RELEASE_LAYOUT=1：打包安装（含 backend/code-audit-backend.jar、config/）
# RELEASE_LAYOUT=0：源码仓库（含 backend/src/）
# 两种布局的可维护配置均在仓库/安装包根目录 config/（不打进 JAR）
detect_install_layout() {
  ROOT_DIR="$(native_root_dir)"
  CONFIG_DIR="$ROOT_DIR/config"
  if [ -f "$ROOT_DIR/backend/code-audit-backend.jar" ]; then
    RELEASE_LAYOUT=1
    JAR_PATH="$ROOT_DIR/backend/code-audit-backend.jar"
    FRONTEND_DIR="$ROOT_DIR/frontend"
    DOCS_DIR="$ROOT_DIR/docs"
  else
    RELEASE_LAYOUT=0
    JAR_PATH=""
    FRONTEND_DIR="$ROOT_DIR/frontend"
    DOCS_DIR="$ROOT_DIR/docs"
  fi
  export ROOT_DIR RELEASE_LAYOUT CONFIG_DIR JAR_PATH FRONTEND_DIR DOCS_DIR
}

config_example_file() {
  if [ -f "$CONFIG_DIR/application.properties.example" ]; then
    echo "$CONFIG_DIR/application.properties.example"
    return 0
  fi
  if [ -f "$ROOT_DIR/backend/src/main/resources/application.properties.example" ]; then
    echo "$ROOT_DIR/backend/src/main/resources/application.properties.example"
    return 0
  fi
  return 1
}

config_local_file() {
  echo "$CONFIG_DIR/application-local.properties"
}

env_example_file() {
  if [ -f "$ROOT_DIR/.env.example" ]; then
    echo "$ROOT_DIR/.env.example"
  elif [ -f "$CONFIG_DIR/env.example" ]; then
    echo "$CONFIG_DIR/env.example"
  elif [ -f "$INSTALL_DIR/config/deps.env.example" ]; then
    echo "$INSTALL_DIR/config/deps.env.example"
  fi
}

# 运行时 .env（Dify 路径等）；打包安装优先 config/.env
active_env_file() {
  if [ -f "$ROOT_DIR/.env" ]; then
    echo "$ROOT_DIR/.env"
    return 0
  fi
  if [ -f "$CONFIG_DIR/.env" ]; then
    echo "$CONFIG_DIR/.env"
    return 0
  fi
  return 1
}
